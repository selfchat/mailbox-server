//! The mailbox's HTTP API. The server binary mounts this router, and so
//! will the desktop app for its built-in mailbox.
//!
//! Open endpoints: `/.well-known/selfchat`, health, pairing (needs a
//! one-time code), deposits and blob downloads (ciphertext only). Everything
//! else needs a request signed by a paired device (selfchat_proto::auth).

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use selfchat_proto::api::*;
use selfchat_proto::auth::{self, AuthError, SignedHeaders};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::DeviceCert;
use selfchat_proto::mailbox::{MailboxStatus, SignedCommand};
use serde::Deserialize;

use crate::limits::Action;
use crate::{now_ms, Node, NodeError};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { message: self.1 })).into_response()
    }
}

impl From<NodeError> for ApiError {
    fn from(e: NodeError) -> Self {
        let status = match &e {
            NodeError::NotFound => StatusCode::NOT_FOUND,
            NodeError::NotPaired => StatusCode::FORBIDDEN,
            NodeError::BadCert => StatusCode::UNAUTHORIZED,
            NodeError::UnknownRecipient | NodeError::NotHeld => StatusCode::NOT_FOUND,
            NodeError::Replayed | NodeError::TooManyPasskeys => StatusCode::CONFLICT,
            NodeError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            NodeError::NotAllowed => StatusCode::FORBIDDEN,
            NodeError::Auth(_) => StatusCode::UNAUTHORIZED,
            NodeError::BadPairingCode | NodeError::BadJoin | NodeError::OwnedBySomeoneElse => StatusCode::FORBIDDEN,
            NodeError::NoRoomForPeople | NodeError::Full => StatusCode::INSUFFICIENT_STORAGE,
            NodeError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            NodeError::Unsupported => StatusCode::NOT_IMPLEMENTED,
            NodeError::GifService => StatusCode::BAD_GATEWAY,
            NodeError::HashMismatch | NodeError::BadName | NodeError::Proto(_) | NodeError::BadUpload(_) => StatusCode::BAD_REQUEST,
            NodeError::Db(_) | NodeError::Migrate(_) | NodeError::Io(_) | NodeError::WrongKey | NodeError::Sealed => {
                tracing::error!(error = %e, "request failed");
                return Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on the mailbox.".into());
            }
        };
        Self(status, e.to_string())
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        Self(StatusCode::UNAUTHORIZED, e.to_string())
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// Who sent a request, for the abuse limits: the client's IP address. Behind
/// a proxy on the same machine (a reverse proxy), the address it
/// passes in `X-Forwarded-For`. Serve the router with
/// `into_make_service_with_connect_info::<SocketAddr>()`; without it every
/// request counts as one sender.
pub struct Sender(pub String);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Sender {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
        let forwarded = || {
            let v = parts.headers.get("x-forwarded-for")?.to_str().ok()?;
            v.split(',').next_back()?.trim().parse::<std::net::IpAddr>().ok()
        };
        let ip = match peer {
            Some(p) if p.is_loopback() || trusted_proxy(&p) => forwarded().unwrap_or(p),
            other => other.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        };
        Ok(Self(ip.to_string()))
    }
}

/// A reverse proxy the owner named in `SELFCHAT_TRUSTED_PROXIES` (addresses,
/// comma-separated). Only it, or one on this machine, may say who a request
/// is from: anyone else's `X-Forwarded-For` is ignored.
fn trusted_proxy(ip: &std::net::IpAddr) -> bool {
    static TRUSTED: std::sync::OnceLock<Vec<std::net::IpAddr>> = std::sync::OnceLock::new();
    TRUSTED
        .get_or_init(|| {
            std::env::var("SELFCHAT_TRUSTED_PROXIES")
                .unwrap_or_default()
                .split(',')
                .filter_map(|a| a.trim().parse().ok())
                .collect()
        })
        .contains(ip)
}

pub fn router(node: Node) -> Router {
    let blob_limit = node.config().max_blob_bytes as usize;
    let backup_limit = node.config().max_backup_bytes as usize;
    Router::new()
        .route(WELL_KNOWN_PATH, get(well_known))
        .route("/v1/health", get(health))
        .route("/v1/pair", post(pair))
        .route("/v1/mailbox", post(deposit).get(fetch))
        .route("/v1/mailbox/ack", post(ack))
        .route("/v1/mailbox/status", get(mailbox_status))
        .route("/v1/status", get(status))
        .route("/v1/inbox/fetch", post(fetch_inbox))
        .route("/v1/inbox/ack", post(ack_inbox))
        .route("/v1/owner", post(owner_command))
        .route(
            "/v1/blobs/{hash}",
            put(put_blob).get(get_blob).layer(DefaultBodyLimit::max(blob_limit)),
        )
        .route(
            "/v1/backup",
            put(put_backup).get(get_backup).layer(DefaultBodyLimit::max(backup_limit)),
        )
        .route("/v1/backups", get(list_backups))
        .with_state(node)
}

fn signed_headers(h: &HeaderMap) -> Option<SignedHeaders> {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
    Some(SignedHeaders {
        cert: get(auth::HEADER_CERT)?,
        time: get(auth::HEADER_TIME)?,
        sig: get(auth::HEADER_SIG)?,
        server: get(auth::HEADER_SERVER),
    })
}

fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map_or(uri.path(), |p| p.as_str())
}

/// Verifies a signed request from a paired device.
async fn authenticate(node: &Node, method: &Method, uri: &Uri, headers: &HeaderMap, body_digest: &str) -> ApiResult<DeviceCert> {
    let server = node.node_id().await?;
    let v = auth::verify_for(signed_headers(headers), &server, method.as_str(), path_and_query(uri), body_digest, now_ms())?;
    if v.legacy {
        tracing::info!(path = uri.path(), "a request signed the old way, for no server in particular; update the app or tool that sent it");
    }
    node.authorize(&v.cert).await?;
    Ok(v.cert)
}

async fn well_known(State(node): State<Node>) -> ApiResult<Json<WellKnown>> {
    Ok(Json(WellKnown {
        protocol: selfchat_proto::PROTOCOL_VERSION,
        min_protocol: selfchat_proto::MIN_PROTOCOL_VERSION,
        server_version: VERSION.into(),
        modes: vec![Mode::PersonalNode],
        features: node.features(),
        paired: node.is_paired().await?,
    }))
}

async fn health() -> Json<Health> {
    Json(Health { ok: true, version: VERSION.into() })
}

async fn pair(State(node): State<Node>, Sender(from): Sender, Json(req): Json<PairRequest>) -> ApiResult<Json<PairResponse>> {
    node.allow(Action::Pair, &from)?;
    let owner = node.pair(&req.code, &req.cert).await?;
    Ok(Json(PairResponse { owner }))
}

async fn deposit(State(node): State<Node>, Sender(from): Sender, Json(env): Json<Envelope>) -> ApiResult<(StatusCode, Json<DepositResponse>)> {
    node.allow(Action::Deposit, &from)?;
    let id = node.deposit_from(&env, None).await?;
    Ok((StatusCode::ACCEPTED, Json(DepositResponse { id })))
}

#[derive(Deserialize)]
struct FetchQuery {
    limit: Option<u32>,
}

async fn fetch(
    State(node): State<Node>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<FetchQuery>,
) -> ApiResult<Json<MailboxList>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    let items = node.fetch(&cert, q.limit.unwrap_or(200)).await?;
    Ok(Json(MailboxList { items }))
}

async fn ack(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> ApiResult<StatusCode> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(&body)).await?;
    let req: AckRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Couldn't read that request.".into()))?;
    node.ack(&cert, &req.ids).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn status(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap) -> ApiResult<Json<NodeStatus>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    Ok(Json(node.status(&cert).await?))
}

async fn mailbox_status(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap) -> ApiResult<Json<MailboxStatus>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    Ok(Json(node.mailbox_status(&cert).await?))
}

/// Inbox mail is collected with the inbox key, which only the inbox's
/// devices have; send it over HTTPS only.
async fn fetch_inbox(State(node): State<Node>, Sender(from): Sender, Json(req): Json<InboxFetchRequest>) -> ApiResult<Json<MailboxList>> {
    node.allow(Action::Inbox, &from)?;
    let items = node.fetch_inbox(&req.key, &req.device, req.limit.unwrap_or(200)).await?;
    Ok(Json(MailboxList { items }))
}

async fn ack_inbox(State(node): State<Node>, Sender(from): Sender, Json(req): Json<InboxAckRequest>) -> ApiResult<StatusCode> {
    node.allow(Action::Inbox, &from)?;
    node.ack_inbox(&req.key, &req.device, &req.ids).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The command carries its own signature, so the request needn't be signed.
async fn owner_command(State(node): State<Node>, Json(cmd): Json<SignedCommand>) -> ApiResult<StatusCode> {
    node.owner_command(&cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The path names the blob's BLAKE3 hash, so the signature covers the path
/// and the body is checked against the hash while it streams in.
async fn put_blob(
    State(node): State<Node>,
    Path(hash): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<StatusCode> {
    let cert = authenticate(&node, &method, &uri, &headers, auth::UNSIGNED_BODY).await?;
    let mut writer = node.blob_writer(&cert.identity, &hash).await?;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(_) => {
                writer.abort().await;
                return Err(ApiError(StatusCode::BAD_REQUEST, "The upload was interrupted.".into()));
            }
        };
        if let Err(e) = writer.write(&chunk).await {
            writer.abort().await;
            return Err(e.into());
        }
    }
    writer.finish().await?;
    Ok(StatusCode::CREATED)
}

/// Anyone with the hash may download; `Range: bytes=…` fetches part of it.
/// A download that reaches the end counts toward the file's recipients.
async fn get_blob(State(node): State<Node>, Path(hash): Path<String>, Sender(from): Sender, headers: HeaderMap) -> ApiResult<Response> {
    let (path, size) = node.blob(&hash).await?;
    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        None => None,
        Some(r) => match parse_range(r, size) {
            Some(range) => Some(range),
            None => {
                return Ok((StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{size}"))]).into_response());
            }
        },
    };
    // Only a download of all of it, from the start, counts toward the
    // file's recipients: not one that asks for just the last byte.
    let whole = range.is_none_or(|(start, end)| start == 0 && end + 1 >= size);
    let done = whole.then(|| (node.clone(), hash, format!("http:{from}")));
    file_response(&node, &path, size, range, done).await
}

/// One range, `bytes=a-b`, `bytes=a-` or `bytes=-n`, as (start, end
/// inclusive). None if it can't be served.
fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || size == 0 {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", n) => {
            let n: u64 = n.parse().ok()?;
            (size.saturating_sub(n), size - 1)
        }
        (a, "") => (a.parse().ok()?, size - 1),
        (a, b) => (a.parse().ok()?, b.parse::<u64>().ok()?.min(size - 1)),
    };
    (start <= end && start < size).then_some((start, end))
}
async fn put_backup(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> ApiResult<Json<BackupInfo>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(&body)).await?;
    Ok(Json(node.put_backup(&cert.identity, &body).await?))
}

#[derive(Deserialize)]
struct BackupQuery {
    /// A kept backup, by when it was made. Leave out for the newest.
    at: Option<i64>,
}

async fn get_backup(
    State(node): State<Node>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<BackupQuery>,
) -> ApiResult<Response> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    let (path, info) = match q.at {
        Some(at) => node.backup_at(&cert.identity, at).await?,
        None => node.backup(&cert.identity).await?,
    };
    file_response(&node, &path, info.size, None, None).await
}

async fn list_backups(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap) -> ApiResult<Json<BackupList>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    Ok(Json(BackupList { backups: node.list_backups(&cert.identity).await? }))
}

/// Streams a stored file, or one range of it, decrypting as it goes. When
/// `done` is given and the response reaches the file's end, that reader has
/// all of the file.
async fn file_response(
    node: &Node,
    path: &std::path::Path,
    size: u64,
    range: Option<(u64, u64)>,
    done: Option<(Node, String, String)>,
) -> ApiResult<Response> {
    let (start, end) = range.unwrap_or((0, size.saturating_sub(1)));
    let len = if size == 0 { 0 } else { end - start + 1 };
    let reader = node.reader(path, start).await?;
    let done = done.filter(|_| start + len >= size);
    let mut headers = vec![
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (header::CONTENT_LENGTH, len.to_string()),
        (header::ACCEPT_RANGES, "bytes".to_string()),
    ];
    let status = if range.is_some() {
        headers.push((header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}")));
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut response = Body::from_stream(sealed_stream(reader, len, done)).into_response();
    *response.status_mut() = status;
    for (k, v) in headers {
        response.headers_mut().insert(k, v.parse().expect("valid header"));
    }
    Ok(response)
}

/// Decrypts `len` bytes of a stored file in 64 KiB chunks as they're sent.
fn sealed_stream(
    reader: crate::files::SealedReader,
    len: u64,
    done: Option<(Node, String, String)>,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::unfold((reader, len, done), |(mut r, left, done)| async move {
        if left == 0 {
            if let Some((node, hash, reader)) = done {
                if let Err(e) = node.blob_read_done(&hash, &reader).await {
                    tracing::warn!(error = %e, "couldn't note a finished download");
                }
            }
            return None;
        }
        match r.read((64 * 1024).min(left as usize)).await {
            Ok(buf) if buf.is_empty() => None,
            Ok(buf) => {
                let left = left - buf.len() as u64;
                Some((Ok(Bytes::from(buf)), (r, left, done)))
            }
            Err(e) => Some((Err(std::io::Error::other(e.to_string())), (r, 0, None))),
        }
    })
}
