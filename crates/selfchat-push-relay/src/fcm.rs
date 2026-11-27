//! Firebase Cloud Messaging (HTTP v1): wakes Android phones.

use std::time::{Duration, Instant};

use ring::signature::RsaKeyPair;
use selfchat_proto::push::WakeKind;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::{jwt, kind_name, SendError};

const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
pub const DEFAULT_BASE: &str = "https://fcm.googleapis.com";

/// The parts of a Google service-account file the relay uses.
#[derive(Deserialize)]
struct Credentials {
    project_id: String,
    private_key: String,
    client_email: String,
    token_uri: String,
}

pub struct Fcm {
    project_id: String,
    client_email: String,
    token_uri: String,
    key: RsaKeyPair,
    base: String,
    http: reqwest::Client,
    /// The access token, and when to get a new one.
    access: Mutex<Option<(String, Instant)>>,
}

impl Fcm {
    /// From the contents of a service-account JSON file. `base` is where
    /// messages are sent (Google's, unless a test says otherwise).
    pub fn from_json(json: &str, base: &str, http: reqwest::Client) -> Result<Self, String> {
        let c: Credentials = serde_json::from_str(json).map_err(|_| "the FCM credentials file isn't a service-account JSON file")?;
        Ok(Self {
            key: jwt::rsa_key(&c.private_key)?,
            project_id: c.project_id,
            client_email: c.client_email,
            token_uri: c.token_uri,
            base: base.trim_end_matches('/').to_owned(),
            http,
            access: Mutex::new(None),
        })
    }

    async fn access_token(&self, force: bool) -> Result<String, SendError> {
        let mut cached = self.access.lock().await;
        if !force {
            if let Some((token, until)) = cached.as_ref() {
                if Instant::now() < *until {
                    return Ok(token.clone());
                }
            }
        }
        let now = jwt::unix_now();
        let assertion = jwt::sign_rs256(
            &self.key,
            &serde_json::json!({ "alg": "RS256", "typ": "JWT" }),
            &serde_json::json!({
                "iss": self.client_email,
                "scope": SCOPE,
                "aud": self.token_uri,
                "iat": now,
                "exp": now + 3600,
            }),
        )
        .map_err(SendError::Upstream)?;
        let res = self
            .http
            .post(&self.token_uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"))
            .send()
            .await
            .map_err(|e| SendError::Upstream(format!("Google's sign-in didn't answer: {}", e.without_url())))?;
        if !res.status().is_success() {
            return Err(SendError::Upstream(format!("Google's sign-in refused the relay ({})", res.status().as_u16())));
        }
        #[derive(Deserialize)]
        struct Reply {
            access_token: String,
            expires_in: Option<u64>,
        }
        let reply: Reply = res.json().await.map_err(|_| SendError::Upstream("Google's sign-in gave an unexpected answer".into()))?;
        // A minute before it runs out, get a new one.
        let life = reply.expires_in.unwrap_or(3600).saturating_sub(60).max(1);
        *cached = Some((reply.access_token.clone(), Instant::now() + Duration::from_secs(life)));
        Ok(reply.access_token)
    }

    pub async fn send(&self, token: &str, kind: WakeKind) -> Result<(), SendError> {
        let body = serde_json::json!({
            "message": {
                "token": token,
                "android": { "priority": "HIGH" },
                "data": { "kind": kind_name(kind) },
            }
        });
        let url = format!("{}/v1/projects/{}/messages:send", self.base, self.project_id);
        for attempt in 0..2 {
            let access = self.access_token(attempt > 0).await?;
            let res = self
                .http
                .post(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await
                .map_err(|e| SendError::Upstream(format!("FCM didn't answer: {}", e.without_url())))?;
            let status = res.status().as_u16();
            if (200..300).contains(&status) {
                return Ok(());
            }
            if status == 401 && attempt == 0 {
                continue;
            }
            let text = res.text().await.unwrap_or_default();
            return Err(classify(status, &text));
        }
        Err(SendError::Upstream("FCM refused the relay's sign-in".into()))
    }
}

/// Whether FCM's error says the device token is no longer any good.
fn classify(status: u16, body: &str) -> SendError {
    let lower = body.to_ascii_lowercase();
    let gone = match status {
        404 => body.contains("UNREGISTERED"),
        400 => body.contains("INVALID_ARGUMENT") && lower.contains("token"),
        _ => false,
    };
    if gone {
        SendError::Gone
    } else {
        SendError::Upstream(format!("FCM answered {status}"))
    }
}
