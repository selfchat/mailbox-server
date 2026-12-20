//! Waking phones when mail arrives for them.
//!
//! Each of an owner's phones can tell this mailbox where to wake it
//! ([`WakeTarget`], set with `OwnerCommand::SetWake`). When mail the owner's
//! devices will collect is stored, every device with a target is woken in
//! the background, at most once per [`crate::NodeConfig::wake_gap_ms`] each.
//! A wake-up carries no message, sender or chat.
//!
//! Targets are sealed with the storage key, like the other things an owner
//! keeps here, and never logged.

use selfchat_proto::push::{WakeKind, WakeTarget};
use sqlx::Row;

use crate::{now_ms, Node, NodeError, Result};

/// How long a wake-up request may take before it's given up on.
#[cfg(feature = "wake")]
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What happened to one wake-up.
#[cfg(feature = "wake")]
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Ok,
    /// The push service no longer knows the device: forget the target.
    Gone,
    Failed,
}

/// The least time between two call wake-ups of one person, in ms.
const RING_GAP_MS: i64 = 10_000;

impl Node {
    /// Sets or clears where `device` (an id) is woken. `owner` (a tag) may
    /// set it only for their own devices; None (the server's CLI) for any.
    pub(crate) async fn set_wake(&self, owner: Option<&str>, device: &str, wake: Option<&WakeTarget>) -> Result<()> {
        if device.is_empty() || device.len() > 64 {
            return Err(NodeError::NotFound);
        }
        let tag = self.device_tag(device);
        let row = sqlx::query("SELECT owner FROM devices WHERE tag = ?").bind(&tag).fetch_optional(self.db()).await?;
        let Some(row) = row else { return Err(NodeError::NotFound) };
        if owner.is_some_and(|o| o != row.get::<String, _>(0)) {
            return Err(NodeError::NotAllowed);
        }
        match wake {
            None => {
                sqlx::query("DELETE FROM wake_targets WHERE device = ?").bind(&tag).execute(self.db()).await?;
            }
            Some(target) => {
                if !target.is_valid() {
                    return Err(NodeError::Proto(selfchat_proto::Error::BadEnvelope));
                }
                self.store_wake(&tag, target).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn store_wake(&self, device_tag: &str, target: &WakeTarget) -> Result<()> {
        // Only while the device is still here: not once it's forgotten.
        sqlx::query(
            "INSERT INTO wake_targets (device, target, updated_at)
             SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM devices WHERE tag = ?1)
             ON CONFLICT(device) DO UPDATE SET target = excluded.target, updated_at = excluded.updated_at",
        )
        .bind(device_tag)
        .bind(self.vault().seal_json(target))
        .bind(now_ms())
        .execute(self.db())
        .await?;
        Ok(())
    }

    /// Where `device` (an id) is woken, if it has a target.
    pub async fn wake_target(&self, device: &str) -> Result<Option<WakeTarget>> {
        Ok(self.wake_target_of(&self.device_tag(device)).await?.map(|(target, _)| target))
    }

    /// The wake target of a device (a tag), and as it's stored: sealed
    /// afresh each time, so it says whether the target was set again since.
    async fn wake_target_of(&self, tag: &str) -> Result<Option<(WakeTarget, Vec<u8>)>> {
        match sqlx::query("SELECT target FROM wake_targets WHERE device = ?").bind(tag).fetch_optional(self.db()).await? {
            Some(r) => {
                let stored: Vec<u8> = r.get(0);
                Ok(Some((self.vault().open_json(&stored)?, stored)))
            }
            None => Ok(None),
        }
    }

    /// Mail was stored in `slot`: wake the devices that will collect it, in
    /// the background so the deposit doesn't wait.
    pub(crate) fn wake_for_slot(&self, slot: &str, kind: WakeKind) {
        let node = self.clone();
        let slot = slot.to_owned();
        tokio::spawn(async move {
            match node.slot_owner(&slot).await {
                Ok(Some(owner)) => node.wake_owner(&owner, kind).await,
                Ok(None) => {}
                Err(e) => tracing::warn!("couldn't wake devices: {e}"),
            }
        });
    }

    /// The owner of mail in `slot`: the slot itself for an owner's own
    /// mail, or the inbox's owner.
    async fn slot_owner(&self, slot: &str) -> Result<Option<String>> {
        let is_owner = sqlx::query("SELECT 1 FROM owners WHERE tag = ?").bind(slot).fetch_optional(self.db()).await?.is_some();
        if is_owner {
            Ok(Some(slot.to_owned()))
        } else {
            self.inbox_owner(slot).await
        }
    }

    /// Wakes `owner`'s (a tag) devices: those listening here at once, and
    /// those with a wake target through it.
    pub(crate) async fn wake_owner(&self, owner: &str, mut kind: WakeKind) {
        // Someone can't keep a phone ringing: a call wake-up at most every
        // few seconds per person; the rest wake for mail.
        if kind == WakeKind::Call {
            let now = now_ms();
            let mut last = self.inner.last_ring.lock().unwrap_or_else(|p| p.into_inner());
            if last.get(owner).is_some_and(|t| now - t < RING_GAP_MS) {
                kind = WakeKind::Mail;
            } else {
                last.insert(owner.to_owned(), now);
            }
        }
        // No one listening is fine.
        let _ = self.inner.listeners.send((owner.to_owned(), kind));
        #[cfg(feature = "wake")]
        if let Err(e) = self.wake_owner_devices(owner, kind).await {
            tracing::warn!("couldn't wake devices: {e}");
        }
    }

    /// Wake-ups for `identity`'s devices from now on, for a device that
    /// listens here ([`selfchat_proto::node::MailboxRequest::Listen`]).
    pub fn listen(&self, identity: &str) -> Listening {
        Listening { owner: self.owner_tag(identity), rx: self.inner.listeners.subscribe() }
    }

    /// Wakes every device of `owner` (a tag) that has a target. Mail
    /// wake-ups of one device are at least `wake_gap_ms` apart; calls
    /// always go.
    #[cfg(feature = "wake")]
    pub(crate) async fn wake_owner_devices(&self, owner: &str, kind: WakeKind) -> Result<()> {
        let rows = sqlx::query("SELECT w.device FROM wake_targets w JOIN devices d ON d.tag = w.device WHERE d.owner = ?")
            .bind(owner)
            .fetch_all(self.db())
            .await?;
        let now = now_ms();
        let gap = self.config().wake_gap_ms;
        for row in rows {
            let tag: String = row.get(0);
            if kind == WakeKind::Mail {
                let mut last = self.inner.last_wake.lock().unwrap_or_else(|p| p.into_inner());
                if last.get(&tag).is_some_and(|t| now - t < gap) {
                    continue;
                }
                last.insert(tag.clone(), now);
            }
            let Some((target, stored)) = self.wake_target_of(&tag).await? else { continue };
            let node = self.clone();
            tokio::spawn(async move {
                match node.send_wake(&target, kind).await {
                    Sent::Ok => {}
                    Sent::Gone => {
                        tracing::info!("a phone's wake target is gone; forgot it");
                        // Only that one: the phone may have set a new one meanwhile.
                        let _ = sqlx::query("DELETE FROM wake_targets WHERE device = ? AND target = ?")
                            .bind(&tag)
                            .bind(&stored)
                            .execute(node.db())
                            .await;
                    }
                    Sent::Failed => tracing::warn!("couldn't wake a phone"),
                }
            });
        }
        Ok(())
    }

    #[cfg(feature = "wake")]
    async fn send_wake(&self, target: &WakeTarget, kind: WakeKind) -> Sent {
        use selfchat_proto::push::{WakeRequest, WAKE_PATH};
        let (url, body) = match target {
            WakeTarget::Relay { relay, platform, token } => (
                format!("{}{WAKE_PATH}", relay.trim_end_matches('/')),
                serde_json::to_value(WakeRequest { platform: *platform, token: token.clone(), kind }).expect("serializes"),
            ),
            WakeTarget::UnifiedPush { endpoint } => {
                (endpoint.clone(), serde_json::json!({ "kind": if kind == WakeKind::Call { "call" } else { "mail" } }))
            }
        };
        let Ok(parsed) = reqwest::Url::parse(&url) else { return Sent::Failed };
        if !self.config().wake_allow_private && is_private_host(&parsed) {
            return Sent::Failed;
        }
        let Ok(client) = reqwest::Client::builder().timeout(SEND_TIMEOUT).redirect(reqwest::redirect::Policy::none()).build() else {
            return Sent::Failed;
        };
        // Errors are logged without the URL: it holds the token.
        let res = match client.post(parsed).json(&body).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("wake request failed: {}", e.without_url());
                return Sent::Failed;
            }
        };
        match (target, res.status().as_u16()) {
            (_, 200..=299) => Sent::Ok,
            (WakeTarget::Relay { .. }, 410) => Sent::Gone,
            (WakeTarget::UnifiedPush { .. }, 404 | 410) => Sent::Gone,
            _ => Sent::Failed,
        }
    }
}

/// Wake-ups for one owner's devices, from [`Node::listen`].
pub struct Listening {
    owner: String,
    rx: tokio::sync::broadcast::Receiver<(String, WakeKind)>,
}

impl Listening {
    /// The next wake-up. Missed ones (too many at once) come back as one
    /// mail wake-up: collecting once picks them all up.
    pub async fn next(&mut self) -> Option<WakeKind> {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match self.rx.recv().await {
                Ok((owner, kind)) if owner == self.owner => return Some(kind),
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => return Some(WakeKind::Mail),
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

/// Whether the URL's host is `localhost` or an address that isn't on the
/// public internet.
#[cfg(feature = "wake")]
fn is_private_host(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") || d.ends_with(".internal")
        }
        Some(url::Host::Ipv4(ip)) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        Some(url::Host::Ipv6(ip)) => {
            ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        None => true,
    }
}

#[cfg(all(test, feature = "wake", feature = "http"))]
mod tests {
    use super::*;
    use crate::NodeConfig;
    use selfchat_proto::envelope::Envelope;
    use selfchat_proto::identity::{DeviceKey, RecoveryWords};
    use selfchat_proto::push::{PushPlatform, WakeRequest};
    use std::sync::{Arc, Mutex};

    type Hits = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

    /// A local server that records posts and answers `status`.
    async fn fake(status: u16) -> (String, Hits) {
        let hits: Hits = Default::default();
        let h = hits.clone();
        let app = axum::Router::new().fallback(axum::routing::post(move |uri: axum::http::Uri, body: String| {
            let h = h.clone();
            async move {
                h.lock().unwrap().push((uri.path().to_owned(), serde_json::from_str(&body).unwrap_or_default()));
                axum::http::StatusCode::from_u16(status).unwrap()
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), hits)
    }

    async fn node(gap: i64, private: bool) -> (Node, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = NodeConfig::new(dir.path());
        cfg.wake_gap_ms = gap;
        cfg.wake_allow_private = private;
        // Some tests pair two people.
        cfg.more_owners = true;
        (Node::open(cfg).await.unwrap(), dir)
    }

    /// Pairs a new owner's first device. Returns the identity words, the
    /// owner's tag and the device id.
    async fn pair(node: &Node) -> (RecoveryWords, String, String) {
        let words = RecoveryWords::generate();
        let cert = words.identity().certify(&DeviceKey::generate(), now_ms());
        node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
        let owner = node.owner_tag(&cert.identity);
        (words, owner, cert.device.clone())
    }

    fn relay(url: &str) -> WakeTarget {
        WakeTarget::Relay { relay: url.into(), platform: PushPlatform::Fcm, token: "tok-1".into() }
    }

    async fn settle() {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }

    #[tokio::test]
    async fn set_wake_stores_clears_and_unpair_forgets() {
        let (node, _d) = node(0, true).await;
        let (_w, alice, phone) = pair(&node).await;
        let (_w2, bob, bob_phone) = pair(&node).await;
        let t = WakeTarget::UnifiedPush { endpoint: "https://push.example.com/abc".into() };
        node.set_wake(Some(&alice), &phone, Some(&t)).await.unwrap();
        assert_eq!(node.wake_target(&phone).await.unwrap(), Some(t));
        // Invalid, unknown and someone else's are refused.
        let bad = WakeTarget::UnifiedPush { endpoint: "http://insecure.example.com".into() };
        assert!(node.set_wake(Some(&alice), &phone, Some(&bad)).await.is_err());
        assert!(matches!(node.set_wake(Some(&alice), "nobody-device", None).await, Err(NodeError::NotFound)));
        assert!(matches!(node.set_wake(Some(&bob), &phone, None).await, Err(NodeError::NotAllowed)));
        // None clears it.
        node.set_wake(Some(&alice), &phone, None).await.unwrap();
        assert_eq!(node.wake_target(&phone).await.unwrap(), None);
        // Unpairing deletes the target.
        node.set_wake(Some(&bob), &bob_phone, Some(&relay("https://push.example.com"))).await.unwrap();
        node.unpair_for(None, &bob_phone).await.unwrap();
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM wake_targets").fetch_one(node.db()).await.unwrap().get(0);
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn waking_posts_to_the_relay_and_honours_the_gap() {
        let (url, hits) = fake(200).await;
        let (node, _d) = node(60_000, true).await;
        let (_w, owner, phone) = pair(&node).await;
        node.store_wake(&node.device_tag(&phone), &relay(&url)).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        settle().await;
        {
            let got = hits.lock().unwrap();
            assert_eq!(got.len(), 1, "the second wake-up is inside the gap");
            assert_eq!(got[0].0, "/v1/wake");
            let req: WakeRequest = serde_json::from_value(got[0].1.clone()).unwrap();
            assert_eq!((req.kind, req.token.as_str()), (WakeKind::Mail, "tok-1"));
        }
        // Calls always go.
        node.wake_owner_devices(&owner, WakeKind::Call).await.unwrap();
        settle().await;
        assert_eq!(hits.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn gone_targets_are_deleted_and_errors_keep_them() {
        let (node, _d) = node(0, true).await;
        let (_w, owner, phone) = pair(&node).await;
        let tag = node.device_tag(&phone);

        let (url, hits) = fake(410).await;
        node.store_wake(&tag, &relay(&url)).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        settle().await;
        assert_eq!(hits.lock().unwrap().len(), 1);
        assert_eq!(node.wake_target(&phone).await.unwrap(), None);

        let (url, _hits) = fake(404).await;
        node.store_wake(&tag, &WakeTarget::UnifiedPush { endpoint: format!("{url}/up") }).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        settle().await;
        assert_eq!(node.wake_target(&phone).await.unwrap(), None);

        let (url, _hits) = fake(500).await;
        node.store_wake(&tag, &relay(&url)).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        settle().await;
        assert!(node.wake_target(&phone).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_target_set_while_a_push_to_the_old_one_fails_is_kept() {
        // The old target's service answers "gone" only after the phone has
        // set its new one.
        let (asked, was_asked) = tokio::sync::oneshot::channel::<()>();
        let (answer, may_answer) = tokio::sync::oneshot::channel::<()>();
        let gates = Arc::new(tokio::sync::Mutex::new(Some((asked, may_answer))));
        let app = axum::Router::new().fallback(axum::routing::post(move || {
            let gates = gates.clone();
            async move {
                if let Some((asked, may_answer)) = gates.lock().await.take() {
                    let _ = asked.send(());
                    let _ = may_answer.await;
                }
                axum::http::StatusCode::GONE
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let (node, _d) = node(0, true).await;
        let (_w, owner, phone) = pair(&node).await;
        node.store_wake(&node.device_tag(&phone), &relay(&url)).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        was_asked.await.unwrap();
        let new = WakeTarget::UnifiedPush { endpoint: "https://push.example.com/new".into() };
        node.set_wake(Some(&owner), &phone, Some(&new)).await.unwrap();
        answer.send(()).unwrap();
        settle().await;
        assert_eq!(node.wake_target(&phone).await.unwrap(), Some(new));
    }

    #[tokio::test]
    async fn a_forgotten_device_gets_no_target() {
        let (node, _d) = node(0, true).await;
        let (_w, _owner, phone) = pair(&node).await;
        node.unpair(&phone).await.unwrap();
        // As if its request had passed the check just before.
        node.store_wake(&node.device_tag(&phone), &relay("https://push.example.com")).await.unwrap();
        assert_eq!(node.wake_target(&phone).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_deposit_wakes_the_owners_phone() {
        let (url, hits) = fake(200).await;
        let (node, _d) = node(60_000, true).await;
        let (words, _owner, phone) = pair(&node).await;
        node.store_wake(&node.device_tag(&phone), &WakeTarget::UnifiedPush { endpoint: format!("{url}/up/abc") }).await.unwrap();
        let env = Envelope::new(&words.identity().id(), &[0u8; 64], now_ms()).unwrap();
        node.deposit(&env).await.unwrap();
        settle().await;
        let got = hits.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "/up/abc");
        assert_eq!(got[0].1, serde_json::json!({ "kind": "mail" }));
    }

    #[tokio::test]
    async fn private_addresses_are_refused_by_default() {
        let (url, hits) = fake(200).await;
        let (node, _d) = node(0, false).await;
        let (_w, owner, phone) = pair(&node).await;
        node.store_wake(&node.device_tag(&phone), &relay(&url)).await.unwrap();
        node.wake_owner_devices(&owner, WakeKind::Mail).await.unwrap();
        settle().await;
        assert!(hits.lock().unwrap().is_empty());
    }
}
