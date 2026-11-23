//! selfchat-proto: everything the app and servers must agree on.
//!
//! - identity and device keys ([`identity`]) and friend links ([`friend_link`])
//! - signed HTTP requests from a device ([`auth`])
//! - device-to-device messaging over iroh, with MLS ([`dm`])
//! - voice calls between two devices ([`call`])
//! - linking a new device to an account with a short code ([`link`])
//! - identity records published to the Mainline DHT ([`record`])
//! - envelopes that carry MLS ciphertext to a mailbox ([`envelope`]), by
//!   opaque inbox ([`inbox`]) and padded to fixed sizes ([`padding`])
//! - mailboxes: allow-lists, limits, offers and owner commands ([`mailbox`])
//! - the signed event log spaces are built on ([`event`])
//! - pairing an app with a personal node ([`pairing`]) and talking to it over iroh ([`node`])
//! - `/.well-known/selfchat` and the server API types ([`api`])
//!
//! Changes here land first, then the app bumps its pinned version. Servers
//! and apps support the current and previous [`PROTOCOL_VERSION`].

pub mod api;
pub mod auth;
pub mod call;
pub mod code;
pub mod dm;
pub mod envelope;
pub mod error;
pub mod event;
pub mod friend_link;
pub mod identity;
pub mod inbox;
pub mod friend_code;
pub mod link;
pub mod mailbox;
pub mod node;
pub mod padding;
pub mod pairing;
pub mod record;
pub mod setup;

pub use error::{Error, Result};

/// Bumped on any breaking change to the wire formats in this crate.
pub const PROTOCOL_VERSION: u32 = 1;
/// The oldest protocol version this build still speaks.
pub const MIN_PROTOCOL_VERSION: u32 = 1;
