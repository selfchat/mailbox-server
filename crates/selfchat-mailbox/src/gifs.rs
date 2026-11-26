//! GIF search for the owner's devices, through the mailbox.
//!
//! The mailbox asks the GIF service (KLIPY or GIPHY, with its owner's key)
//! and fetches the GIFs itself, so the
//! service sees the mailbox's address and one id for the whole mailbox, never the
//! person searching, their device or who they chat with. Only the owner's
//! devices may search. Results are remembered for a while so a device can
//! fetch the GIFs it was shown, by id: the mailbox never fetches an address a
//! device gives it.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use selfchat_proto::node::Gif;

use crate::{NodeError, Result};

/// Which GIF service a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GifProvider {
    Klipy,
    Giphy,
}

impl GifProvider {
    /// Its name, as people see it ("Powered by …").
    pub fn name(self) -> &'static str {
        match self {
            Self::Klipy => "KLIPY",
            Self::Giphy => "GIPHY",
        }
    }
}

/// The GIF service a mailbox is set up with, and its key.
#[derive(Clone)]
pub struct GifService {
    pub provider: GifProvider,
    pub key: String,
}

impl GifService {
    pub fn klipy(key: impl Into<String>) -> Self {
        Self { provider: GifProvider::Klipy, key: key.into() }
    }

    pub fn giphy(key: impl Into<String>) -> Self {
        Self { provider: GifProvider::Giphy, key: key.into() }
    }
}

// The key stays out of logs.
impl std::fmt::Debug for GifService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GifService").field("provider", &self.provider).finish_non_exhaustive()
    }
}

/// GIFs per search page.
const PER_PAGE: u32 = 24;
/// Searches longer than this are cut.
const MAX_QUERY: usize = 50;
/// The largest GIF the mailbox fetches.
const MAX_GIF_BYTES: usize = 15 * 1024 * 1024;
/// GIFs remembered from searches, newest kept.
const REMEMBERED: usize = 2000;
/// Fetched GIFs kept in memory, for the parts that follow the first.
const CACHED: usize = 24;

#[derive(Clone)]
struct Found {
    preview: String,
    full: String,
}

/// A GIF service client: searches and fetches GIFs, remembering what it found.
/// A mailbox uses one for its owner and friends; an app can use one to
/// search directly, when its user chooses that.
pub struct Gifs {
    /// One or both services; with both, each search asks both and mixes
    /// the answers.
    services: Vec<GifService>,
    http: reqwest::Client,
    /// One id for the whole mailbox, so the service can't tell people apart.
    customer: String,
    found: Mutex<(HashMap<String, Found>, VecDeque<String>)>,
    cache: Mutex<VecDeque<(String, std::sync::Arc<Vec<u8>>)>>,
}

impl Gifs {
    pub fn new(service: GifService) -> Self {
        Self::with(vec![service])
    }

    /// Searches every service given (KLIPY and GIPHY, say) together.
    pub fn with(services: Vec<GifService>) -> Self {
        let http = reqwest::Client::builder()
            .user_agent("selfchat-server")
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            services,
            http,
            customer: hex::encode(rand::random::<[u8; 16]>()),
            found: Mutex::default(),
            cache: Mutex::default(),
        }
    }

    /// Which services this searches.
    pub fn providers(&self) -> Vec<GifProvider> {
        self.services.iter().map(|s| s.provider).collect()
    }

    /// GIFs for `query` (trending when empty), and the next page if any.
    /// With more than one service, their answers are mixed one by one, and
    /// a service that fails is left out unless they all do.
    pub async fn search(&self, query: &str, page: u32) -> Result<(Vec<Gif>, Option<u32>)> {
        let query: String = query.trim().chars().take(MAX_QUERY).collect();
        let page = page.max(1);
        let answers = futures_util::future::join_all(self.services.iter().map(|s| self.search_one(s, &query, page))).await;
        let mut lists: Vec<Vec<Gif>> = Vec::new();
        let mut more = false;
        let mut failed = None;
        for a in answers {
            match a {
                Ok((gifs, m)) => {
                    lists.push(gifs);
                    more |= m;
                }
                Err(e) => failed = Some(e),
            }
        }
        if lists.is_empty() {
            return Err(failed.unwrap_or(NodeError::GifService));
        }
        Ok((mix(lists), more.then_some(page + 1)))
    }

    async fn search_one(&self, service: &GifService, query: &str, page: u32) -> Result<(Vec<Gif>, bool)> {
        let req = match service.provider {
            GifProvider::Klipy => {
                let base = format!("https://api.klipy.com/api/v1/{}/gifs", service.key);
                let req = if query.is_empty() {
                    self.http.get(format!("{base}/trending"))
                } else {
                    self.http.get(format!("{base}/search")).query(&[("q", query)])
                };
                req.query(&[
                    ("page", page.to_string()),
                    ("per_page", PER_PAGE.to_string()),
                    ("customer_id", self.customer.clone()),
                    ("content_filter", "medium".into()),
                ])
            }
            GifProvider::Giphy => {
                let req = if query.is_empty() {
                    self.http.get("https://api.giphy.com/v1/gifs/trending")
                } else {
                    self.http.get("https://api.giphy.com/v1/gifs/search").query(&[("q", query)])
                };
                req.query(&[
                    ("api_key", service.key.clone()),
                    ("limit", PER_PAGE.to_string()),
                    ("offset", ((page - 1) * PER_PAGE).to_string()),
                    ("rating", "pg-13".into()),
                    ("random_id", self.customer.clone()),
                ])
            }
        };
        let body: serde_json::Value = req
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(gif_error)?
            .json()
            .await
            .map_err(gif_error)?;
        let (gifs, found, more) = match service.provider {
            GifProvider::Klipy => parse_klipy(&body),
            GifProvider::Giphy => parse_giphy(&body),
        };
        {
            let mut f = self.found.lock().unwrap_or_else(|p| p.into_inner());
            for (id, item) in found {
                if f.0.insert(id.clone(), item).is_none() {
                    f.1.push_back(id);
                }
            }
            while f.1.len() > REMEMBERED {
                if let Some(old) = f.1.pop_front() {
                    f.0.remove(&old);
                }
            }
        }
        Ok((gifs, more))
    }

    /// Part of a GIF from the searches, from `offset`, and its whole size.
    pub async fn part(&self, id: &str, preview: bool, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        let url = {
            let f = self.found.lock().unwrap_or_else(|p| p.into_inner());
            let found = f.0.get(id).ok_or(NodeError::NotFound)?;
            if preview { found.preview.clone() } else { found.full.clone() }
        };
        let bytes = self.fetch(&url).await?;
        let total = bytes.len() as u64;
        let start = offset.min(total) as usize;
        let end = (start + max).min(bytes.len());
        Ok((bytes[start..end].to_vec(), total))
    }

    /// [`Self::part`] only from what's already fetched: for a friend's
    /// later parts, which must never make the server fetch the GIF again.
    pub fn cached_part(&self, id: &str, preview: bool, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        let url = {
            let f = self.found.lock().unwrap_or_else(|p| p.into_inner());
            let found = f.0.get(id).ok_or(NodeError::NotFound)?;
            if preview { found.preview.clone() } else { found.full.clone() }
        };
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let (_, bytes) = cache.iter().find(|(u, _)| *u == url).ok_or(NodeError::NotFound)?;
        let total = bytes.len() as u64;
        let start = offset.min(total) as usize;
        let end = (start + max).min(bytes.len());
        Ok((bytes[start..end].to_vec(), total))
    }

    async fn fetch(&self, url: &str) -> Result<std::sync::Arc<Vec<u8>>> {
        if !gif_host(url) {
            return Err(NodeError::NotFound);
        }
        if let Some((_, b)) = self.cache.lock().unwrap_or_else(|p| p.into_inner()).iter().find(|(u, _)| u == url) {
            return Ok(b.clone());
        }
        let mut res = self.http.get(url).send().await.and_then(|r| r.error_for_status()).map_err(gif_error)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(gif_error)? {
            bytes.extend_from_slice(&chunk);
            if bytes.len() > MAX_GIF_BYTES {
                return Err(NodeError::TooLarge);
            }
        }
        let bytes = std::sync::Arc::new(bytes);
        let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        c.push_back((url.to_owned(), bytes.clone()));
        while c.len() > CACHED {
            c.pop_front();
        }
        Ok(bytes)
    }
}

/// Only the GIF service's own addresses, over HTTPS: a search result naming
/// anywhere else isn't fetched.
fn gif_host(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    u.scheme() == "https"
        && u.host_str().is_some_and(|h| ["klipy.com", "giphy.com"].iter().any(|d| h == *d || h.ends_with(&format!(".{d}"))))
}

fn gif_error(e: reqwest::Error) -> NodeError {
    tracing::warn!(error = %e.without_url(), "GIF service request failed");
    NodeError::GifService
}

/// Results from a KLIPY search or trending answer: the GIFs, where each
/// one's preview and full GIF are, and whether there's another page.
fn parse_klipy(body: &serde_json::Value) -> (Vec<Gif>, Vec<(String, Found)>, bool) {
    let data = &body["data"];
    let items = data["data"].as_array().cloned().unwrap_or_default();
    let mut gifs = Vec::new();
    let mut found = Vec::new();
    for item in &items {
        let id = match &item["id"] {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => continue,
        };
        let file = &item["file"];
        let gif = |size: &str| {
            let g = &file[size]["gif"];
            g["url"].as_str().map(|u| (u.to_owned(), g["width"].as_u64().unwrap_or(0), g["height"].as_u64().unwrap_or(0)))
        };
        // The picker shows a small one; sending uses a medium one, big
        // enough to look right in a chat and small enough to send quickly.
        let Some((full, width, height)) = gif("md").or_else(|| gif("hd")).or_else(|| gif("sm")) else { continue };
        let preview = gif("sm").or_else(|| gif("xs")).map_or_else(|| full.clone(), |p| p.0);
        if !full.starts_with("https://") || !preview.starts_with("https://") {
            continue;
        }
        let title = item["title"].as_str().unwrap_or("GIF").chars().take(100).collect();
        let id = format!("klipy-{id}");
        gifs.push(Gif { id: id.clone(), title, width: width as u32, height: height as u32 });
        found.push((id, Found { preview, full }));
    }
    let more = data["has_next"].as_bool().unwrap_or(false);
    (gifs, found, more)
}

/// Several services' answers as one list, taking one from each in turn.
fn mix(lists: Vec<Vec<Gif>>) -> Vec<Gif> {
    let mut iters: Vec<_> = lists.into_iter().map(Vec::into_iter).collect();
    let mut out = Vec::new();
    loop {
        let before = out.len();
        for i in &mut iters {
            out.extend(i.next());
        }
        if out.len() == before {
            return out;
        }
    }
}

/// Results from a GIPHY search or trending answer, like [`parse_klipy`].
fn parse_giphy(body: &serde_json::Value) -> (Vec<Gif>, Vec<(String, Found)>, bool) {
    let items = body["data"].as_array().cloned().unwrap_or_default();
    let mut gifs = Vec::new();
    let mut found = Vec::new();
    // GIPHY writes sizes as text ("200").
    let num = |v: &serde_json::Value| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(0);
    for item in &items {
        let Some(id) = item["id"].as_str().filter(|s| !s.is_empty() && s.len() <= 64) else { continue };
        let images = &item["images"];
        let gif = |size: &str| {
            let g = &images[size];
            g["url"].as_str().map(|u| (u.to_owned(), num(&g["width"]), num(&g["height"])))
        };
        // Sending uses a medium one (under 2 MB); the picker a small one.
        let Some((full, width, height)) = gif("downsized_medium").or_else(|| gif("downsized")).or_else(|| gif("fixed_width")) else {
            continue;
        };
        let preview = gif("fixed_width_downsampled").or_else(|| gif("fixed_width_small")).map_or_else(|| full.clone(), |p| p.0);
        if !gif_host(&full) || !gif_host(&preview) {
            continue;
        }
        let title = item["title"].as_str().filter(|t| !t.trim().is_empty()).unwrap_or("GIF").chars().take(100).collect();
        let id = format!("giphy-{id}");
        gifs.push(Gif { id: id.clone(), title, width: width as u32, height: height as u32 });
        found.push((id, Found { preview, full }));
    }
    let p = &body["pagination"];
    let more = num(&p["offset"]) + num(&p["count"]) < num(&p["total_count"]);
    (gifs, found, more)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_giphy_results() {
        let body = serde_json::json!({
            "data": [
                {
                    "id": "abc123", "title": "Dog nods",
                    "images": {
                        "downsized_medium": { "url": "https://media2.giphy.com/media/abc123/giphy.gif", "width": "480", "height": "270" },
                        "fixed_width_downsampled": { "url": "https://media2.giphy.com/media/abc123/200w_d.gif", "width": "200", "height": "113" }
                    }
                },
                { "id": "elsewhere", "images": { "downsized": { "url": "https://evil.example/x.gif", "width": "1", "height": "1" } } },
                { "id": "", "images": {} }
            ],
            "pagination": { "total_count": 100, "count": 24, "offset": 0 }
        });
        let (gifs, found, more) = parse_giphy(&body);
        assert!(more);
        assert_eq!(gifs, vec![Gif { id: "giphy-abc123".into(), title: "Dog nods".into(), width: 480, height: 270 }]);
        assert_eq!(found[0].1.preview, "https://media2.giphy.com/media/abc123/200w_d.gif");
        let last = serde_json::json!({ "data": [], "pagination": { "total_count": 24, "count": 24, "offset": 0 } });
        assert!(!parse_giphy(&last).2, "no more after the last page");
    }

    #[test]
    fn only_the_services_own_addresses_are_fetched() {
        assert!(gif_host("https://media0.giphy.com/media/x/giphy.gif"));
        assert!(gif_host("https://static.klipy.com/a.gif"));
        assert!(!gif_host("http://media0.giphy.com/x.gif"));
        assert!(!gif_host("https://giphy.com.evil.example/x.gif"));
        assert!(!gif_host("https://notgiphy.com/x.gif"));
    }

    #[test]
    fn both_services_answers_are_mixed() {
        let g = |id: &str| Gif { id: id.into(), title: String::new(), width: 1, height: 1 };
        let mixed = mix(vec![vec![g("klipy-1"), g("klipy-2"), g("klipy-3")], vec![g("giphy-1")]]);
        let ids: Vec<&str> = mixed.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["klipy-1", "giphy-1", "klipy-2", "klipy-3"]);
    }

    #[test]
    fn keys_stay_out_of_logs() {
        let s = format!("{:?}", GifService::giphy("secret-key"));
        assert!(!s.contains("secret-key"), "{s}");
    }

    #[test]
    fn reads_klipy_results() {
        let body = serde_json::json!({
            "result": true,
            "data": {
                "data": [
                    {
                        "id": 123, "title": "Cat waves",
                        "file": {
                            "md": { "gif": { "url": "https://static.klipy.com/md.gif", "width": 320, "height": 240 } },
                            "sm": { "gif": { "url": "https://static.klipy.com/sm.gif", "width": 160, "height": 120 } }
                        }
                    },
                    { "id": "bad", "file": { "md": { "gif": { "url": "http://insecure.example/x.gif" } } } },
                    { "id": "none", "file": {} }
                ],
                "current_page": 1, "per_page": 24, "has_next": true
            }
        });
        let (gifs, found, more) = parse_klipy(&body);
        assert!(more);
        assert_eq!(gifs, vec![Gif { id: "klipy-123".into(), title: "Cat waves".into(), width: 320, height: 240 }]);
        assert_eq!(found[0].1.preview, "https://static.klipy.com/sm.gif");
        assert_eq!(found[0].1.full, "https://static.klipy.com/md.gif");
    }
}
