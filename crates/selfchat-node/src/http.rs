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
use serde::Deserialize;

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
            NodeError::UnknownRecipient => StatusCode::NOT_FOUND,
            NodeError::BadPairingCode => StatusCode::FORBIDDEN,
            NodeError::Full => StatusCode::INSUFFICIENT_STORAGE,
            NodeError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            NodeError::Unsupported => StatusCode::NOT_IMPLEMENTED,
            NodeError::HashMismatch | NodeError::Proto(_) | NodeError::BadUpload(_) => StatusCode::BAD_REQUEST,
            NodeError::Db(_) | NodeError::Migrate(_) | NodeError::Io(_) => {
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

pub fn router(node: Node) -> Router {
    let blob_limit = node.config().max_blob_bytes as usize;
    let backup_limit = node.config().max_backup_bytes as usize;
    Router::new()
        .route(WELL_KNOWN_PATH, get(well_known))
        .route("/v1/health", get(health))
        .route("/v1/pair", post(pair))
        .route("/v1/mailbox", post(deposit).get(fetch))
        .route("/v1/mailbox/ack", post(ack))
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
        features: vec!["mailbox".into(), "blobs".into(), "backup".into()],
        paired: node.is_paired().await?,
    }))
}

async fn health() -> Json<Health> {
    Json(Health { ok: true, version: VERSION.into() })
}

async fn pair(State(node): State<Node>, Json(req): Json<PairRequest>) -> ApiResult<Json<PairResponse>> {
    let owner = node.pair(&req.code, &req.cert).await?;
    Ok(Json(PairResponse { owner }))
}

async fn deposit(State(node): State<Node>, Json(env): Json<Envelope>) -> ApiResult<(StatusCode, Json<DepositResponse>)> {
    let id = node.deposit(&env).await?;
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
    file_response(&path, size).await
}

async fn put_backup(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> ApiResult<Json<BackupInfo>> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(&body)).await?;
    Ok(Json(node.put_backup(&cert.identity, &body).await?))
}

async fn get_backup(State(node): State<Node>, method: Method, uri: Uri, headers: HeaderMap) -> ApiResult<Response> {
    let cert = authenticate(&node, &method, &uri, &headers, &auth::body_digest(b"")).await?;
    let (path, info) = node.backup(&cert.identity).await?;
    file_response(&path, info.size).await
}

async fn file_response(path: &std::path::Path, size: u64) -> ApiResult<Response> {
    let file = tokio::fs::File::open(path).await.map_err(NodeError::from)?;
    let stream = tokio_stream(file);
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, size.to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

/// Reads a file in 64 KiB chunks without pulling in tokio-util.
fn tokio_stream(file: tokio::fs::File) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    use tokio::io::AsyncReadExt;
    futures_util::stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    })
}
