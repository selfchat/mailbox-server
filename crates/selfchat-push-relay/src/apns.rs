//! Apple Push Notification service (token authentication): wakes iPhones.

use std::time::{Duration, Instant};

use ring::signature::EcdsaKeyPair;
use selfchat_proto::push::{PushPlatform, WakeKind};
use tokio::sync::Mutex;

use crate::{jwt, SendError};

pub const DEFAULT_BASE: &str = "https://api.push.apple.com";
pub const DEFAULT_SANDBOX_BASE: &str = "https://api.sandbox.push.apple.com";
/// Apple wants the signed token renewed between every 20 and 60 minutes.
const TOKEN_LIFE: Duration = Duration::from_secs(40 * 60);

pub struct Apns {
    key: EcdsaKeyPair,
    key_id: String,
    team_id: String,
    topic: String,
    base: String,
    sandbox_base: String,
    http: reqwest::Client,
    jwt: Mutex<Option<(String, Instant)>>,
}

impl Apns {
    /// From the contents of the `.p8` key file.
    pub fn new(
        key_pem: &str,
        key_id: &str,
        team_id: &str,
        topic: &str,
        base: &str,
        sandbox_base: &str,
        http: reqwest::Client,
    ) -> Result<Self, String> {
        Ok(Self {
            key: jwt::ec_key(key_pem)?,
            key_id: key_id.to_owned(),
            team_id: team_id.to_owned(),
            topic: topic.to_owned(),
            base: base.trim_end_matches('/').to_owned(),
            sandbox_base: sandbox_base.trim_end_matches('/').to_owned(),
            http,
            jwt: Mutex::new(None),
        })
    }

    async fn provider_token(&self, force: bool) -> Result<String, SendError> {
        let mut cached = self.jwt.lock().await;
        if !force {
            if let Some((token, made)) = cached.as_ref() {
                if made.elapsed() < TOKEN_LIFE {
                    return Ok(token.clone());
                }
            }
        }
        let token = jwt::sign_es256(
            &self.key,
            &serde_json::json!({ "alg": "ES256", "kid": self.key_id }),
            &serde_json::json!({ "iss": self.team_id, "iat": jwt::unix_now() }),
        )
        .map_err(SendError::Upstream)?;
        *cached = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    pub async fn send(&self, platform: PushPlatform, token: &str, kind: WakeKind) -> Result<(), SendError> {
        let base = if platform == PushPlatform::ApnsSandbox { &self.sandbox_base } else { &self.base };
        let url = format!("{base}/3/device/{token}");
        let (push_type, topic, body) = match kind {
            WakeKind::Call => ("voip", format!("{}.voip", self.topic), serde_json::json!({ "kind": "call" })),
            // A notification service extension in the app replaces the text.
            _ => (
                "alert",
                self.topic.clone(),
                serde_json::json!({
                    "aps": {
                        "alert": { "title": "selfchat", "body": "New message" },
                        "mutable-content": 1,
                        "sound": "default",
                    },
                    "kind": "mail",
                }),
            ),
        };
        let res = self
            .http
            .post(url)
            .bearer_auth(self.provider_token(false).await?)
            .header("apns-push-type", push_type)
            .header("apns-topic", topic)
            .header("apns-priority", "10")
            .json(&body)
            .send()
            .await
            .map_err(|e| SendError::Upstream(format!("APNs didn't answer: {}", e.without_url())))?;
        let status = res.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let text = res.text().await.unwrap_or_default();
        let reason = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("reason").and_then(|r| r.as_str().map(str::to_owned)))
            .unwrap_or_default();
        if status == 403 && reason == "ExpiredProviderToken" {
            let _ = self.provider_token(true).await;
        }
        if status == 410 || (status == 400 && reason == "BadDeviceToken") || reason == "Unregistered" {
            return Err(SendError::Gone);
        }
        Err(SendError::Upstream(format!("APNs answered {status} {reason}")))
    }
}
