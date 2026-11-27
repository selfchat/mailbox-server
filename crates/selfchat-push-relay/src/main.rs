//! The push relay: the only server the publisher runs.
//!
//! Apple and Google only deliver notifications sent with the publisher's
//! credentials. The relay sees device tokens and empty wake-up pings, never
//! message content or who is talking to whom. Mailbox servers ask it to wake
//! a phone (`POST /v1/wake`); the phone then fetches its mail from its
//! mailbox servers.

mod apns;
mod fcm;
mod jwt;
mod limits;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use selfchat_proto::api::{ErrorBody, Health};
use selfchat_proto::push::{PushPlatform, TokenGone, WakeKind, WakeRequest, MAX_TOKEN_LEN, WAKE_PATH};

#[derive(Parser)]
#[command(version, about = "selfchat push relay")]
struct Args {
    #[arg(long, env = "SELFCHAT_PUSH_LISTEN", default_value = "0.0.0.0:7490")]
    listen: String,
    /// Google service-account JSON file, for waking Android phones (FCM).
    #[arg(long, env = "SELFCHAT_PUSH_FCM_CREDENTIALS")]
    fcm_credentials: Option<PathBuf>,
    /// Where FCM messages go. Only changes for tests.
    #[arg(long, env = "SELFCHAT_PUSH_FCM_URL", default_value = fcm::DEFAULT_BASE)]
    fcm_url: String,
    /// Apple `.p8` signing key, for waking iPhones (APNs).
    #[arg(long, env = "SELFCHAT_PUSH_APNS_KEY")]
    apns_key: Option<PathBuf>,
    #[arg(long, env = "SELFCHAT_PUSH_APNS_KEY_ID")]
    apns_key_id: Option<String>,
    #[arg(long, env = "SELFCHAT_PUSH_APNS_TEAM_ID")]
    apns_team_id: Option<String>,
    /// The app's bundle id.
    #[arg(long, env = "SELFCHAT_PUSH_APNS_TOPIC", default_value = "app.selfchat")]
    apns_topic: String,
    /// Where APNs pushes go. Only changes for tests.
    #[arg(long, env = "SELFCHAT_PUSH_APNS_URL", default_value = apns::DEFAULT_BASE)]
    apns_url: String,
    #[arg(long, env = "SELFCHAT_PUSH_APNS_SANDBOX_URL", default_value = apns::DEFAULT_SANDBOX_BASE)]
    apns_sandbox_url: String,
}

/// Why a push didn't go.
#[derive(Debug)]
pub enum SendError {
    /// Apple or Google says the device token is no longer valid.
    Gone,
    /// Anything else, as a message safe to log (it never holds a token).
    Upstream(String),
}

pub fn kind_name(kind: WakeKind) -> &'static str {
    if kind == WakeKind::Call {
        "call"
    } else {
        "mail"
    }
}

pub struct Relay {
    pub fcm: Option<fcm::Fcm>,
    pub apns: Option<apns::Apns>,
    pub limits: limits::Limiter,
}

type Shared = Arc<Relay>;

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client")
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(ErrorBody { message: message.into() })).into_response()
}

/// Whether `token` could be a token for `platform`.
fn token_ok(platform: PushPlatform, token: &str) -> bool {
    if token.is_empty() || token.len() > MAX_TOKEN_LEN {
        return false;
    }
    match platform {
        // Apple's tokens are hexadecimal.
        PushPlatform::Apns | PushPlatform::ApnsSandbox => token.len() <= 200 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        PushPlatform::Fcm => token.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b)),
    }
}

async fn wake(State(state): State<Shared>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<WakeRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "That isn't a wake-up request.");
    };
    if req.kind == WakeKind::Unknown {
        return error(StatusCode::BAD_REQUEST, "This relay doesn't know that kind of wake-up.");
    }
    if !token_ok(req.platform, &req.token) {
        return error(StatusCode::BAD_REQUEST, "That device token isn't valid.");
    }
    let apple = req.platform != PushPlatform::Fcm;
    if (apple && state.apns.is_none()) || (!apple && state.fcm.is_none()) {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            if apple { "This relay isn't set up to wake iPhones." } else { "This relay isn't set up to wake Android phones." },
        );
    }
    if !state.limits.allow(&req.token, req.kind) {
        return error(StatusCode::TOO_MANY_REQUESTS, "Too many wake-ups. Try again in a moment.");
    }
    let sent = match (req.platform, &state.fcm, &state.apns) {
        (PushPlatform::Fcm, Some(fcm), _) => fcm.send(&req.token, req.kind).await,
        (platform, _, Some(apns)) => apns.send(platform, &req.token, req.kind).await,
        _ => unreachable!("checked above"),
    };
    match sent {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(SendError::Gone) => (StatusCode::GONE, Json(TokenGone { message: "That device token is no longer valid.".into() })).into_response(),
        Err(SendError::Upstream(why)) => {
            tracing::warn!("wake-up failed: {why}");
            error(StatusCode::BAD_GATEWAY, "Apple or Google didn't take the wake-up. Try again later.")
        }
    }
}

fn router(state: Shared) -> Router {
    Router::new()
        .route("/v1/health", get(|| async { Json(Health { ok: true, version: env!("CARGO_PKG_VERSION").into() }) }))
        .route(WAKE_PATH, post(wake))
        // A wake-up is a few hundred bytes.
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(state)
}

fn read(path: &PathBuf, what: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path).map_err(|e| std::io::Error::new(e.kind(), format!("couldn't read {what} ({}): {e}", path.display())))
}

fn invalid(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)
}

fn build_state(args: &Args) -> std::io::Result<Relay> {
    let fcm = match &args.fcm_credentials {
        Some(path) => Some(fcm::Fcm::from_json(&read(path, "the FCM credentials")?, &args.fcm_url, http_client()).map_err(invalid)?),
        None => None,
    };
    let apns = match &args.apns_key {
        Some(path) => {
            let (Some(key_id), Some(team_id)) = (&args.apns_key_id, &args.apns_team_id) else {
                return Err(invalid("SELFCHAT_PUSH_APNS_KEY needs SELFCHAT_PUSH_APNS_KEY_ID and SELFCHAT_PUSH_APNS_TEAM_ID".into()));
            };
            Some(
                apns::Apns::new(&read(path, "the APNs key")?, key_id, team_id, &args.apns_topic, &args.apns_url, &args.apns_sandbox_url, http_client())
                    .map_err(invalid)?,
            )
        }
        None => None,
    };
    if fcm.is_none() && apns.is_none() {
        tracing::warn!("no push credentials set: every wake-up will be answered with 503");
    }
    Ok(Relay { fcm, apns, limits: limits::Limiter::default() })
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Args::parse();
    let state = Arc::new(build_state(&args)?);
    tracing::info!(
        "push relay listening on {} (Android: {}, iPhone: {})",
        args.listen,
        if state.fcm.is_some() { "on" } else { "off" },
        if state.apns.is_some() { "on" } else { "off" }
    );
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    axum::serve(listener, router(state)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request};
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use http_body_util::BodyExt;
    use ring::signature::{KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256};
    use std::sync::Mutex;
    use tower::ServiceExt;

    /// One request a fake server saw.
    #[derive(Clone, Debug)]
    struct Seen {
        path: String,
        headers: HeaderMap,
        body: String,
    }

    type Log = Arc<Mutex<Vec<Seen>>>;

    /// A local server that records what it gets and answers by `reply`.
    async fn fake(reply: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static) -> (String, Log) {
        let log: Log = Default::default();
        let (l, reply) = (log.clone(), Arc::new(reply));
        let app = Router::new().fallback(move |req: Request<Body>| {
            let (l, reply) = (l.clone(), reply.clone());
            async move {
                let (parts, body) = req.into_parts();
                let body = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned();
                let seen = Seen { path: parts.uri.path().to_owned(), headers: parts.headers, body };
                let (status, text) = reply(&seen);
                l.lock().unwrap().push(seen);
                (StatusCode::from_u16(status).unwrap(), text)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), log)
    }

    fn pem(label: &str, der: &[u8]) -> String {
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", STANDARD.encode(der))
    }

    fn rsa_pem() -> (String, Vec<u8>) {
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::pkcs8::EncodePrivateKey;
        let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        let public = key.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
        (key.to_pkcs8_pem(Default::default()).unwrap().to_string(), public)
    }

    fn ec_pem() -> (String, Vec<u8>) {
        let rng = ring::rand::SystemRandom::new();
        let der = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref(), &rng).unwrap();
        (pem("PRIVATE KEY", der.as_ref()), pair.public_key().as_ref().to_vec())
    }

    fn claims(jwt: &str) -> serde_json::Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
    }

    fn signature_ok(jwt: &str, check: impl Fn(&[u8], &[u8]) -> bool) -> bool {
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        check(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
    }

    fn bearer(h: &HeaderMap) -> String {
        h.get("authorization").unwrap().to_str().unwrap().trim_start_matches("Bearer ").to_owned()
    }

    async fn post_wake(app: &Router, body: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::post(WAKE_PATH).header("content-type", "application/json").body(Body::from(body.to_owned())).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    fn wake_body(platform: &str, token: &str, kind: &str) -> String {
        format!(r#"{{"platform":"{platform}","token":"{token}","kind":"{kind}"}}"#)
    }

    /// A relay whose FCM and APNs both point at local fakes.
    struct Rig {
        app: Router,
        google: Log,
        apple: Log,
        apple_sandbox: Log,
        public_rsa: Vec<u8>,
        public_ec: Vec<u8>,
    }

    async fn rig(limits: limits::Limits, fcm_reply: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static, apns_reply: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static) -> Rig {
        let (google_url, google) = fake(move |s| {
            if s.path == "/token" {
                (200, r#"{"access_token":"access-1","expires_in":3600}"#.into())
            } else {
                fcm_reply(s)
            }
        })
        .await;
        let (apple_url, apple) = fake(apns_reply).await;
        let (sandbox_url, apple_sandbox) = fake(|_| (200, String::new())).await;
        let (rsa_private, public_rsa) = rsa_pem();
        let creds = serde_json::json!({
            "project_id": "demo-project",
            "private_key": rsa_private,
            "client_email": "relay@demo-project.example.com",
            "token_uri": format!("{google_url}/token"),
        });
        let fcm = fcm::Fcm::from_json(&creds.to_string(), &google_url, http_client()).unwrap();
        let (ec_private, public_ec) = ec_pem();
        let apns = apns::Apns::new(&ec_private, "KEY123", "TEAM456", "app.selfchat", &apple_url, &sandbox_url, http_client()).unwrap();
        let state = Arc::new(Relay { fcm: Some(fcm), apns: Some(apns), limits: limits::Limiter::new(limits) });
        Rig { app: router(state), google, apple, apple_sandbox, public_rsa, public_ec }
    }

    fn loose() -> limits::Limits {
        limits::Limits { mail_gap: Duration::ZERO, ..Default::default() }
    }

    #[tokio::test]
    async fn fcm_wakes_an_android_phone_and_reuses_its_access_token() {
        let r = rig(loose(), |_| (200, "{}".into()), |_| (200, String::new())).await;
        let (status, _) = post_wake(&r.app, &wake_body("fcm", "abc:DEF-123", "mail")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = post_wake(&r.app, &wake_body("fcm", "other-token", "call")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let seen = r.google.lock().unwrap().clone();
        // One sign-in, two messages.
        assert_eq!(seen.iter().filter(|s| s.path == "/token").count(), 1);
        let sends: Vec<_> = seen.iter().filter(|s| s.path != "/token").collect();
        assert_eq!(sends.len(), 2);
        assert_eq!(sends[0].path, "/v1/projects/demo-project/messages:send");
        assert_eq!(bearer(&sends[0].headers), "access-1");
        let body: serde_json::Value = serde_json::from_str(&sends[0].body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"message":{"token":"abc:DEF-123","android":{"priority":"HIGH"},"data":{"kind":"mail"}}})
        );
        let body: serde_json::Value = serde_json::from_str(&sends[1].body).unwrap();
        assert_eq!(body["message"]["data"]["kind"], "call");

        // The sign-in was a signed RS256 assertion.
        let signin = seen.iter().find(|s| s.path == "/token").unwrap();
        let assertion = signin.body.split("assertion=").nth(1).unwrap();
        assert!(signin.body.starts_with("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
        let c = claims(assertion);
        assert_eq!(c["scope"], "https://www.googleapis.com/auth/firebase.messaging");
        assert_eq!(c["iss"], "relay@demo-project.example.com");
        assert!(signature_ok(assertion, |msg, sig| UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &r.public_rsa).verify(msg, sig).is_ok()));
    }

    #[tokio::test]
    async fn fcm_token_gone_is_a_410() {
        let r = rig(
            loose(),
            |s| {
                if s.body.contains("old-token") {
                    (404, r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#.into())
                } else if s.body.contains("bad-token") {
                    (400, r#"{"error":{"code":400,"message":"The registration token is not a valid FCM registration token","status":"INVALID_ARGUMENT"}}"#.into())
                } else {
                    (500, "{}".into())
                }
            },
            |_| (200, String::new()),
        )
        .await;
        for token in ["old-token", "bad-token"] {
            let (status, body) = post_wake(&r.app, &wake_body("fcm", token, "mail")).await;
            assert_eq!(status, StatusCode::GONE, "{token}");
            assert!(body["message"].is_string());
        }
        // Other trouble is the relay's or Google's, not the token's.
        let (status, _) = post_wake(&r.app, &wake_body("fcm", "fine-token", "mail")).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn apns_sends_mail_as_an_alert_and_calls_as_voip() {
        let r = rig(loose(), |_| (200, "{}".into()), |_| (200, String::new())).await;
        let (status, _) = post_wake(&r.app, &wake_body("apns", "ab12cd34", "mail")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = post_wake(&r.app, &wake_body("apns", "ef56ab78", "call")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        let seen = r.apple.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        let h = |s: &Seen, n: &str| s.headers.get(n).unwrap().to_str().unwrap().to_owned();
        assert_eq!(seen[0].path, "/3/device/ab12cd34");
        assert_eq!(h(&seen[0], "apns-push-type"), "alert");
        assert_eq!(h(&seen[0], "apns-topic"), "app.selfchat");
        assert_eq!(h(&seen[0], "apns-priority"), "10");
        let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
        assert_eq!(body["aps"]["alert"], serde_json::json!({"title":"selfchat","body":"New message"}));
        assert_eq!(body["aps"]["mutable-content"], 1);
        assert_eq!(body["kind"], "mail");
        assert_eq!(seen[1].path, "/3/device/ef56ab78");
        assert_eq!(h(&seen[1], "apns-push-type"), "voip");
        assert_eq!(h(&seen[1], "apns-topic"), "app.selfchat.voip");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&seen[1].body).unwrap(), serde_json::json!({"kind":"call"}));

        // The same signed token both times, ES256 with the team and key ids.
        let jwt = bearer(&seen[0].headers);
        assert_eq!(jwt, bearer(&seen[1].headers));
        assert_eq!(claims(&jwt)["iss"], "TEAM456");
        let header: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').next().unwrap()).unwrap()).unwrap();
        assert_eq!(header, serde_json::json!({"alg":"ES256","kid":"KEY123"}));
        assert!(signature_ok(&jwt, |msg, sig| UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &r.public_ec).verify(msg, sig).is_ok()));
    }

    #[tokio::test]
    async fn apns_sandbox_goes_to_the_sandbox() {
        let r = rig(loose(), |_| (200, "{}".into()), |_| (200, String::new())).await;
        let (status, _) = post_wake(&r.app, &wake_body("apnsSandbox", "ab12cd34", "mail")).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(r.apple_sandbox.lock().unwrap().len(), 1);
        assert!(r.apple.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn apns_token_gone_is_a_410() {
        let r = rig(
            loose(),
            |_| (200, "{}".into()),
            |s| {
                if s.path.ends_with("aa11") {
                    (410, r#"{"reason":"Unregistered"}"#.into())
                } else if s.path.ends_with("bb22") {
                    (400, r#"{"reason":"BadDeviceToken"}"#.into())
                } else {
                    (400, r#"{"reason":"PayloadEmpty"}"#.into())
                }
            },
        )
        .await;
        assert_eq!(post_wake(&r.app, &wake_body("apns", "aa11", "mail")).await.0, StatusCode::GONE);
        assert_eq!(post_wake(&r.app, &wake_body("apns", "bb22", "mail")).await.0, StatusCode::GONE);
        assert_eq!(post_wake(&r.app, &wake_body("apns", "cc33", "mail")).await.0, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn a_token_gets_one_mail_wake_up_per_gap_and_a_burst_of_calls() {
        let limits = limits::Limits { call_burst: 2, ..Default::default() };
        let r = rig(limits, |_| (200, "{}".into()), |_| (200, String::new())).await;
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "tok-a", "mail")).await.0, StatusCode::NO_CONTENT);
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "tok-a", "mail")).await.0, StatusCode::TOO_MANY_REQUESTS);
        // Another phone is separate.
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "tok-b", "mail")).await.0, StatusCode::NO_CONTENT);
        // Calls: a burst, then a stop.
        for _ in 0..2 {
            assert_eq!(post_wake(&r.app, &wake_body("fcm", "tok-a", "call")).await.0, StatusCode::NO_CONTENT);
        }
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "tok-a", "call")).await.0, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn the_whole_relay_has_a_limit_too() {
        let limits = limits::Limits { mail_gap: Duration::ZERO, overall_per_second: 3, ..Default::default() };
        let r = rig(limits, |_| (200, "{}".into()), |_| (200, String::new())).await;
        let mut statuses = Vec::new();
        for i in 0..5 {
            statuses.push(post_wake(&r.app, &wake_body("fcm", &format!("tok-{i}"), "mail")).await.0);
        }
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::NO_CONTENT).count(), 3);
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 2);
    }

    #[tokio::test]
    async fn platforms_without_credentials_are_503() {
        let state = Arc::new(Relay { fcm: None, apns: None, limits: limits::Limiter::default() });
        let app = router(state);
        for platform in ["fcm", "apns", "apnsSandbox"] {
            let (status, body) = post_wake(&app, &wake_body(platform, "abc123", "mail")).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{platform}");
            assert!(body["message"].as_str().unwrap().contains("isn't set up"));
        }
    }

    #[tokio::test]
    async fn bad_requests_are_refused() {
        let r = rig(loose(), |_| (200, "{}".into()), |_| (200, String::new())).await;
        assert_eq!(post_wake(&r.app, "not json").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "abc", "video")).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "", "mail")).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(post_wake(&r.app, &wake_body("fcm", "has space", "mail")).await.0, StatusCode::BAD_REQUEST);
        // Apple tokens are hex, and a token can't climb out of its path.
        assert_eq!(post_wake(&r.app, &wake_body("apns", "../../x", "mail")).await.0, StatusCode::BAD_REQUEST);
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(post_wake(&r.app, &wake_body("fcm", &long, "mail")).await.0, StatusCode::BAD_REQUEST);
        // A huge body is cut off.
        let huge = wake_body("fcm", &"a".repeat(20_000), "mail");
        assert_eq!(post_wake(&r.app, &huge).await.0, StatusCode::PAYLOAD_TOO_LARGE);
        // Nothing reached Apple or Google.
        assert!(r.google.lock().unwrap().is_empty() && r.apple.lock().unwrap().is_empty());
        // The old registration endpoint is gone.
        let res = r.app.clone().oneshot(Request::post("/v1/register").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
