//! The push relay: the only server the publisher runs (Phase 6: Mobile).
//!
//! Apple and Google only deliver notifications sent with the publisher's
//! credentials. The relay sees device tokens and empty wake-up pings, never
//! message content or who is talking to whom. Mailbox servers ask it to wake
//! a phone; the phone then fetches its mail from its mailbox servers.
//!
//! The endpoints exist so apps and mailbox servers can be built against them; sending
//! through APNs (including call pushes for CallKit) and FCM comes in Phase 6: Mobile.

use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use selfchat_proto::api::{ErrorBody, Health};

#[derive(Parser)]
#[command(version, about = "selfchat push relay")]
struct Args {
    #[arg(long, env = "SELFCHAT_PUSH_LISTEN", default_value = "0.0.0.0:7490")]
    listen: String,
}

async fn not_yet() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ErrorBody { message: "The push relay arrives with the phone apps.".into() }),
    )
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Args::parse();
    let app = Router::new()
        .route("/v1/health", get(|| async { Json(Health { ok: true, version: env!("CARGO_PKG_VERSION").into() }) }))
        .route("/v1/register", post(not_yet))
        .route("/v1/wake", post(not_yet));
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("push relay listening on {}", args.listen);
    axum::serve(listener, app).await
}
