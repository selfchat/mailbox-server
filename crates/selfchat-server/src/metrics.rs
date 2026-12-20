//! Numbers for Prometheus, off unless `--metrics-listen` is set: how much is
//! stored and waiting, never whose. On an address of its own, so the public
//! one never shows them.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::SocketAddr;

use anyhow::{Context, Result};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use selfchat_mailbox::{now_ms, Node};
use selfchat_proto::api::NodeStatus;

/// `SELFCHAT_METRICS_LISTEN`: an address, or empty for off (Docker Compose
/// passes unset settings on as empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listen(pub Option<SocketAddr>);

pub fn parse_listen(s: &str) -> Result<Listen, String> {
    match s.trim() {
        "" => Ok(Listen(None)),
        s => s.parse().map(|a| Listen(Some(a))).map_err(|_| format!("\"{s}\" isn't an address with a port, like 127.0.0.1:9480")),
    }
}

/// Answers `GET /metrics` on `addr` until the server stops.
pub async fn serve(node: Node, addr: SocketAddr) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("couldn't listen on {addr} for metrics. Is something else using that port?"))?;
    tracing::info!("metrics on http://{addr}/metrics");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router(node)).await {
            tracing::warn!(error = %e, "metrics stopped");
        }
    });
    Ok(())
}

fn router(node: Node) -> Router {
    Router::new().route(
        "/metrics",
        get(move || async move {
            match node.status_local().await {
                Ok(s) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], render(&s, now_ms())).into_response(),
                Err(e) => {
                    tracing::warn!(error = %e, "couldn't read the metrics");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }),
    )
}

/// The numbers in Prometheus' text format.
fn render(s: &NodeStatus, now: i64) -> String {
    let mut out = format!(
        "# HELP selfchat_mailbox_info The version running.\n# TYPE selfchat_mailbox_info gauge\nselfchat_mailbox_info{{version=\"{}\"}} 1\n",
        s.version
    );
    let mut gauge = |name: &str, help: &str, value: u64| {
        let _ = write!(out, "# HELP selfchat_mailbox_{name} {help}\n# TYPE selfchat_mailbox_{name} gauge\nselfchat_mailbox_{name} {value}\n");
    };
    let people: HashSet<&str> = s.devices.iter().map(|d| d.identity.as_str()).collect();
    let day = 24 * 60 * 60 * 1000;
    let active = s.devices.iter().filter(|d| now - d.last_seen < day).count();
    if let Some(started) = s.started_at {
        gauge("uptime_seconds", "How long the server has been running.", (now - started).max(0) as u64 / 1000);
    }
    gauge("people", "People with a paired device.", people.len() as u64);
    gauge("devices", "Paired devices.", s.devices.len() as u64);
    gauge("devices_active", "Devices seen in the last 24 hours.", active as u64);
    gauge("messages_waiting", "Messages waiting to be collected.", s.mail_waiting);
    gauge("messages_bytes", "Space the waiting messages use.", s.mail_bytes);
    gauge("files", "Files kept.", s.files);
    gauge("files_bytes", "Space the files use.", s.file_bytes);
    gauge("backups", "App backups kept.", s.backups);
    gauge("backups_bytes", "Space the app backups use.", s.backup_bytes);
    gauge("disk_used_bytes", "Space the data folder uses.", s.disk_used);
    if let Some(free) = s.disk_free {
        gauge("disk_free_bytes", "Space free on the data folder's disk.", free);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use selfchat_mailbox::{NodeConfig, StorageKey};
    use selfchat_proto::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn empty_means_off() {
        assert_eq!(parse_listen(" ").unwrap(), Listen(None));
        assert_eq!(parse_listen("127.0.0.1:9480").unwrap().0, Some("127.0.0.1:9480".parse().unwrap()));
        assert!(parse_listen("9480").is_err());
    }

    #[tokio::test]
    async fn counts_without_saying_whose() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = NodeConfig::new(dir.path());
        cfg.storage_key = Some(StorageKey::generate());
        let node = Node::open(cfg).await.unwrap();
        let alice = RecoveryWords::generate();
        let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
        node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
        node.put_backup(&cert.identity, &[7; 500]).await.unwrap();

        let text = render(&node.status_local().await.unwrap(), now_ms());
        for line in [
            "selfchat_mailbox_people 1",
            "selfchat_mailbox_devices 1",
            "selfchat_mailbox_devices_active 1",
            "selfchat_mailbox_messages_waiting 0",
            "selfchat_mailbox_backups 1",
            "selfchat_mailbox_backups_bytes 500",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} isn't in:\n{text}");
        }
        assert!(!text.contains(&cert.identity) && !text.contains(&cert.device));
        // Every number has its help and type.
        let count = |start: &str| text.lines().filter(|l| l.starts_with(start)).count();
        assert_eq!(count("# HELP"), count("selfchat_mailbox_"));
        assert_eq!(count("# TYPE"), count("selfchat_mailbox_"));
    }
}
