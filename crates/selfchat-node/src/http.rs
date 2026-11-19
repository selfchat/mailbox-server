//! The personal node's HTTP API. The server binary mounts this router, and
//! so will the desktop app when it runs as a personal node.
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
            NodeError::Replayed => StatusCode::CONFLICT,
            NodeError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            NodeError::NotAllowed => StatusCode::FORBIDDEN,
            NodeError::Auth(_) => StatusCode::UNAUTHORIZED,
            NodeError::BadPairingCode => StatusCode::FORBIDDEN,
            NodeError::Full => StatusCode::INSUFFICIENT_STORAGE,
            NodeError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            NodeError::Unsupported => StatusCode::NOT_IMPLEMENTED,
            NodeError::HashMismatch | NodeError::Proto(_) | NodeError::BadUpload(_) => StatusCode::BAD_REQUEST,
            NodeError::Db(_) | NodeError::Migrate(_) | NodeError::Io(_) | NodeError::WrongKey | NodeError::Sealed => {
                tracing::error!(error = %e, "request failed");
                return Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong on the personal node.".into());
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
/// a proxy on the same machine (Caddy in the Docker setup), the address it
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
            Some(p) if p.is_loopback() || is_private(&p) => forwarded().unwrap_or(p),
            other => other.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        };
        Ok(Self(ip.to_string()))
    }
}

/// A proxy on a private network (a Docker bridge) counts as local.
fn is_private(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private(),
        std::net::IpAddr::V6(_) => false,
    }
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
        .with_state(node)
}

fn signed_headers(h: &HeaderMap) -> Option<SignedHeaders> {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
    Some(SignedHeaders {
        cert: get(auth::HEADER_CERT)?,
        time: get(auth::HEADER_TIME)?,
        sig: get(auth::HEADER_SIG)?,
    })
}

fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map_or(uri.path(), |p| p.as_str())
}

/// Verifies a signed request from a paired device.
async fn authenticate(node: &Node, method: &Method, uri: &Uri, headers: &HeaderMap, body_digest: &str) -> ApiResult<DeviceCert> {
    let cert = auth::verify(signed_headers(headers), method.as_str(), path_and_query(uri), body_digest, now_ms())?;
    node.authorize(&cert).await?;
    Ok(cert)
}

async fn well_known(State(node): State<Node>) -> ApiResult<Json<WellKnown>> {
    Ok(Json(WellKnown {
        protocol: selfchat_proto::PROTOCOL_VERSION,
        min_protocol: selfchat_proto::MIN_PROTOCOL_VERSION,
        server_version: VERSION.into(),
        modes: vec![Mode::PersonalNode],
        features: crate::FEATURES.iter().map(|f| f.to_string()).collect(),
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
async fn fetch_inbox(State(node): State<Node>, Json(req): Json<InboxFetchRequest>) -> ApiResult<Json<MailboxList>> {
    let items = node.fetch_inbox(&req.key, &req.device, req.limit.unwrap_or(200)).await?;
    Ok(Json(MailboxList { items }))
}

async fn ack_inbox(State(node): State<Node>, Json(req): Json<InboxAckRequest>) -> ApiResult<StatusCode> {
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

async fn get_blob(State(node): State<Node>, Path(hash): Path<String>) -> ApiResult<Response> {
    let (path, size) = node.blob(&hash).await?;
    file_response(&node, &path, size).await
}

async fn put_backup(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> ApiResult<Json<BackupInfo>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(&body)).await?;
    Ok(Json(node.put_backup(&cert.identity, &body).await?))
}

async fn get_backup(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap) -> ApiResult<Response> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    let (path, info) = node.backup(&cert.identity).await?;
    file_response(&node, &path, info.size).await
}

async fn file_response(node: &Node, path: &std::path::Path, size: u64) -> ApiResult<Response> {
    let reader = node.reader(path, 0).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
        ],
        Body::from_stream(sealed_stream(reader)),
    )
        .into_response())
}

/// Decrypts a stored file in 64 KiB chunks as it's sent.
fn sealed_stream(reader: crate::files::SealedReader) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::unfold(reader, |mut r| async move {
        match r.read(64 * 1024).await {
            Ok(buf) if buf.is_empty() => None,
            Ok(buf) => Some((Ok(Bytes::from(buf)), r)),
            Err(e) => Some((Err(std::io::Error::other(e.to_string())), r)),
        }
    })
}
