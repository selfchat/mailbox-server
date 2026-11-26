//! Device-to-device messaging: the protocol apps speak over iroh.
//!
//! Every request travels on its own QUIC bi-stream under [`ALPN`]: the
//! sender writes one length-prefixed JSON [`Request`] and the receiver
//! answers with one [`Response`]. iroh authenticates the sending device by
//! its endpoint key; each request also carries the device's certificate so
//! the receiver learns which identity it belongs to, and the receiver checks
//! that the certificate names the device that connected.
//!
//! Messages themselves are MLS (RFC 9420). A DM is a group of two people and
//! every device is a member. MLS bytes are carried as base64.
//!
//! 1. To start a chat, the creator asks each member device for a fresh key
//!    package ([`Request::KeyPackage`]).
//! 2. It adds them to a new group and sends each a [`Request::Welcome`]
//!    with the chat's details.
//! 3. After that, commits and application messages go out as
//!    [`Request::Mls`], in order, to every other member device.
//!
//! Application messages decrypt to an [`AppMessage`].
//!
//! Voice calls ring over this protocol ([`Request::Ring`],
//! [`Request::CallEnd`]); the call itself runs on its own connection, see
//! [`crate::call`].

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::DeviceCert;
pub use crate::mailbox::{MailboxOffer, MailboxReply};

/// ALPN for device-to-device messaging, version 1.
pub const ALPN: &[u8] = b"selfchat/dm/1";

/// Largest frame either side accepts.
pub const MAX_FRAME: usize = 1024 * 1024;

/// MLS ciphersuite for all selfchat groups:
/// MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 (0x0001). Ed25519 matches
/// identity and device keys, so a device's MLS signature key is its device key.
pub const MLS_CIPHERSUITE: u16 = 0x0001;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Request {
    /// "I'm online." Sent to friends' devices on start, so anything queued
    /// for this device goes out straight away.
    Ping { from: DeviceCert },
    /// "This is my status now." Sent straight to friends' devices when it
    /// changes and every few minutes; never stored or relayed, so a friend
    /// you haven't heard from lately counts as offline.
    Presence { from: DeviceCert, presence: Presence },
    /// "Send me a key package so I can add you to a chat." From someone
    /// who isn't a friend yet, `first` carries the invite token and proof
    /// of work ([`crate::first_contact`]).
    KeyPackage {
        from: DeviceCert,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first: Option<crate::first_contact::FirstContact>,
    },
    /// "You've been added to a chat." Carries the MLS Welcome, which
    /// includes the ratchet tree, and for a first contact, `first`.
    #[serde(rename_all = "camelCase")]
    Welcome {
        from: DeviceCert,
        welcome: String,
        chat: ChatInfo,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first: Option<crate::first_contact::FirstContact>,
    },
    /// A commit or application message for a group, MLS-serialized.
    #[serde(rename_all = "camelCase")]
    Mls { from: DeviceCert, group: String, message: String },
    /// "I'm typing in this chat" (or I stopped). Like presence, sent
    /// straight to devices already connected and never stored or relayed.
    /// Expires on its own after a few seconds without a refresh.
    Typing { from: DeviceCert, chat: String, typing: bool },
    /// "Send me part of a file you sent or received", from `offset`, at most
    /// [`BLOB_CHUNK`] bytes. Answered with [`Response::Blob`].
    Blob { from: DeviceCert, id: String, offset: u64 },
    /// A note between a person's own devices (closing a chat, clearing or
    /// deleting messages for yourself). `sealed` is encrypted with a key only
    /// that person's devices have, derived from their recovery words by the
    /// app. The receiver checks `from` is certified by its own identity and
    /// ignores it otherwise. Older apps answer with an error.
    ///
    /// Like [`Self::Mls`], it may be deposited on the person's own mailboxes
    /// for their devices that are offline: mailboxes never read what an
    /// envelope carries.
    Own { from: DeviceCert, sealed: String },
    /// From 0.20: "I'm calling you" in a direct chat; from 0.23 also in a
    /// group, sent to every member's devices (see [`crate::call`]). Sent straight to each
    /// of the friend's devices and never stored or relayed. Each device that
    /// answers [`Response::Ok`] rings until the caller sends
    /// [`Self::CallEnd`], or for at most [`RING_SECS`] plus a little. To
    /// answer, a device connects to the caller with [`crate::call::ALPN`].
    /// A device already in a call answers [`Response::Error`]; older apps
    /// can't read it and answer with an error too.
    Ring { from: DeviceCert, chat: String, call: String },
    /// From 0.20: a call that hasn't started yet is over: the caller gave up
    /// or another device answered (to devices that were ringing), or the
    /// person declined (to the caller). A call that has started ends by
    /// closing its connection instead.
    CallEnd { from: DeviceCert, call: String, reason: CallEndReason },
}

/// Why a call ended before it started, in [`Request::CallEnd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CallEndReason {
    /// The caller hung up, or nobody answered in time.
    Cancelled,
    /// Another device of the person being called answered.
    Answered,
    /// The person being called declined.
    Declined,
}

/// How long a call rings before the caller gives up, in seconds.
pub const RING_SECS: u64 = 45;

/// How a call went, in [`AppMessage::Call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum CallOutcome {
    /// Nobody answered (or the caller hung up first).
    Missed,
    /// The person being called declined.
    Declined,
    /// They talked, for [`AppMessage::Call`]'s `duration_ms`.
    Answered,
}

impl Request {
    pub fn from(&self) -> &DeviceCert {
        match self {
            Self::Ping { from }
            | Self::Presence { from, .. }
            | Self::KeyPackage { from, .. }
            | Self::Welcome { from, .. }
            | Self::Mls { from, .. }
            | Self::Typing { from, .. }
            | Self::Blob { from, .. }
            | Self::Own { from, .. }
            | Self::Ring { from, .. }
            | Self::CallEnd { from, .. } => from,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Response {
    #[serde(rename_all = "camelCase")]
    KeyPackage { key_package: String },
    /// Accepted. For [`Request::Mls`] this is the delivery receipt.
    Ok,
    /// Refused or failed. `retry` says whether sending again later may work.
    Error { message: String, retry: bool },
    /// Part of an encrypted file: `data` (base64) from the requested offset,
    /// and the file's whole size.
    Blob { data: String, total: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChatKind {
    Direct,
    Group,
}

/// What a new member needs to show the chat: its kind, title and people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatInfo {
    /// The chat's id, shared by every member. For a DM it is derived from
    /// both identities, so both sides land in the same chat.
    pub id: String,
    pub kind: ChatKind,
    pub title: Option<String>,
    pub members: Vec<MemberInfo>,
    /// Groups: who started it. The owner may do everything, and is the only
    /// one who changes [`Self::grants`]. Older apps leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Groups: what members other than the owner may do. Anyone not listed
    /// may only talk. Apps check every change against this and ignore ones
    /// the sender wasn't allowed to make.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
}

/// What one member of a group may do besides talking.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Grant {
    pub identity: String,
    pub add_people: bool,
    pub remove_people: bool,
    /// Change the group's name.
    pub edit_group: bool,
    /// From 0.24: delete the group for everyone ([`AppMessage::GroupDeleted`]).
    /// Left out when off, so grants read the same in older apps.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub delete_group: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberInfo {
    pub identity: String,
    pub name: String,
    pub color: String,
}

/// What friends see next to your name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PresenceState {
    Online,
    Away,
    /// Do not disturb.
    Busy,
    /// Sent when you go invisible or close the app.
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Presence {
    pub state: PresenceState,
    /// How long friends should trust this before treating you as offline,
    /// in seconds. Refreshed well before it runs out.
    pub ttl: u32,
}

/// The plaintext of an MLS application message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum AppMessage {
    /// A message. `id` is chosen by the sender so every device stores the
    /// same id. Everything after `sent_at` is optional: apps that don't know
    /// a field ignore it, and leave it out when they send.
    #[serde(rename_all = "camelCase")]
    Text {
        id: String,
        body: String,
        sent_at: i64,
        /// The message this one replies to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
        /// Identities @-mentioned in `body`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mentions: Vec<String>,
        /// Files sent with the message. Each is fetched separately with
        /// [`Request::Blob`].
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<Attachment>,
        /// Forwarded from another chat.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        forwarded: bool,
    },
    /// The author changed the text of one of their messages.
    #[serde(rename_all = "camelCase")]
    Edit {
        id: String,
        body: String,
        edited_at: i64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mentions: Vec<String>,
    },
    /// Adds (`on`) or removes a reaction to a message.
    React { id: String, emoji: String, on: bool },
    /// Pins (`on`) or unpins a message for everyone in the chat. In a group
    /// with an owner, only people who may edit the group can.
    Pin { id: String, on: bool },
    /// A preview of the first link in one of the author's messages, sent
    /// just after the message so sending never waits on fetching it.
    Embed { id: String, embed: Embed },
    /// "I've read everything up to this time."
    #[serde(rename_all = "camelCase")]
    Read { up_to: i64 },
    /// The sender's current name, colour, picture, "About me" and custom
    /// status.
    Profile {
        name: String,
        color: String,
        /// The profile picture as a `data:image/...;base64,` URL of at most
        /// [`MAX_AVATAR_BYTES`]; `""` removes it. Left out by apps that
        /// don't send pictures, which leaves the current one as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        avatar: Option<String>,
        /// From 0.14: "About me", at most [`MAX_ABOUT_CHARS`]; `""` clears
        /// it. Left out by older apps, which leaves the current one as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        about: Option<String>,
        /// From 0.14: the custom status. One with empty text and no emoji
        /// clears it. Left out by older apps, which leaves the current one
        /// as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<CustomStatus>,
        /// From 0.16: the profile banner (see [`Banner`]); `""` removes it.
        /// Left out by older apps, which leaves the current one as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        banner: Option<String>,
        /// From 0.26: the colour friends see your name in, `#rrggbb` (see
        /// [`name_color`]); `""` goes back to the usual text colour. Each
        /// app makes it readable on its own theme. Left out by older apps,
        /// which leaves the current one as it is.
        #[serde(rename = "nameColor", default, skip_serializing_if = "Option::is_none")]
        name_color: Option<String>,
    },
    /// The chat's title or members changed.
    Chat { info: ChatInfo },
    /// Deletes a message for everyone. The author may delete their own
    /// messages; in a group with an owner, people who may edit the group
    /// ([`Grant::edit_group`], and the owner) may delete anyone's. Apps check
    /// this like [`Self::Pin`] and ignore deletes the sender wasn't allowed
    /// to make. Apps before 0.10 read it as [`Self::Unknown`], so the
    /// message stays for them.
    Delete { id: String },
    /// "I'll hold your mail on my mailbox." Sent in a direct chat. Answered
    /// with [`Self::MailboxReply`].
    MailboxOffer(MailboxOffer),
    /// Accepts or declines a [`Self::MailboxOffer`].
    MailboxReply(MailboxReply),
    /// "I've stopped holding your mail there" (from the mailbox's owner) or
    /// "Stop holding my mail there" (from the person it held mail for).
    MailboxStop { mailbox: String },
    /// From 0.18: "Keep this piece of my recovery words for me", sent in a
    /// direct chat ([`crate::recovery`]). The friend keeps the newest set
    /// from each person and never shows it as a message. The sender's own
    /// devices note which friends hold a share.
    RecoveryShare { share: crate::recovery::Share },
    /// From 0.18: "Delete the share of mine you hold from this set": the
    /// sender split their words again without you, or turned friend
    /// recovery off.
    RecoveryDrop { set: String },
    /// From 0.18: the sender's account moved to a new identity key
    /// ([`crate::key_change`]). Sent in every chat, before the sender's
    /// devices update their certificates in it.
    KeyChange { change: crate::key_change::KeyChange },
    /// From 0.19: "You're my friend", signed by the sender for the friend
    /// they send it to ([`crate::vouch`]), so the friend's requests to
    /// people who know the sender can say so. Sent in a direct chat, and
    /// again before it expires.
    Vouch { at: i64, sig: String },
    /// From 0.20: a voice call in this chat is over. Sent by the caller once
    /// it ends, so every device of both people shows it in the chat,
    /// including a missed call on devices that were off. `id` is chosen by
    /// the caller like a message's. Older apps read it as [`Self::Unknown`].
    #[serde(rename_all = "camelCase")]
    Call {
        id: String,
        sent_at: i64,
        outcome: CallOutcome,
        /// How long they talked, for [`CallOutcome::Answered`].
        #[serde(default, skip_serializing_if = "is_zero")]
        duration_ms: u64,
    },
    /// From 0.23: who's in the group call going on in this group
    /// ([`crate::call`]). Sent in the group by a device in the call whenever
    /// someone joins or leaves, so every member's devices can show the call
    /// and join it late with `call`. `people` are identities; empty means
    /// the call is over. Apps keep the newest by `at`. Older apps read it as
    /// [`Self::Unknown`].
    #[serde(rename_all = "camelCase")]
    GroupCall {
        call: String,
        /// When the call started, in milliseconds since the epoch.
        started_at: i64,
        /// When this update was sent, to keep the newest.
        at: i64,
        people: Vec<String>,
    },
    /// From 0.24: the group is deleted, for everyone. Sent in the group by
    /// its owner, or someone they allowed to ([`Grant::delete_group`]); each
    /// member's devices check that and then remove the group and everything
    /// in it. Older apps read it as [`Self::Unknown`] and keep the group.
    GroupDeleted { at: i64 },
    /// From 0.24: the sender left the group. Their devices have already
    /// dropped it; the others take them off the member list, and a device
    /// allowed to remove people removes theirs from the group's encryption
    /// too. Older apps read it as [`Self::Unknown`].
    Left { at: i64 },
    /// A kind of message from a newer app. Ignored, so new kinds never
    /// break older apps.
    #[serde(other)]
    Unknown,
}

/// A file sent with a message. The file is encrypted with `key` and stored
/// by the sender's devices as `id`; recipients fetch it with
/// [`Request::Blob`] and check it against `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    /// BLAKE3 of the encrypted file, hex.
    pub id: String,
    pub name: String,
    pub mime: String,
    /// Size of the file, before encryption.
    pub size: u64,
    /// XChaCha20-Poly1305 key, base64.
    pub key: String,
    /// For pictures and videos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// A small preview (a `data:image/...` URL of at most
    /// [`MAX_THUMB_BYTES`]): a blurred placeholder for a picture, the first
    /// frame of a video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb: Option<String>,
}

/// Largest preview in an [`Attachment`].
pub const MAX_THUMB_BYTES: usize = 24 * 1024;

/// A link preview, made by the sender so readers don't contact the site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Embed {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The site's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// A small picture, as a `data:image/...;base64,` URL of at most
    /// [`MAX_EMBED_IMAGE_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// The link is a picture: show `image` large.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_image: bool,
    /// A video that can play in the chat, e.g. `youtube:dQw4w9WgXcQ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<String>,
}

/// Largest preview picture in an [`Embed`].
pub const MAX_EMBED_IMAGE_BYTES: usize = 200 * 1024;
/// Largest piece of a file in one [`Response::Blob`].
pub const BLOB_CHUNK: usize = 512 * 1024;

/// Largest profile picture, as a data URL. A 256-pixel WebP is far smaller.
pub const MAX_AVATAR_BYTES: usize = 96 * 1024;

/// Longest "About me" in [`AppMessage::Profile`], in characters.
pub const MAX_ABOUT_CHARS: usize = 190;
/// Largest banner picture, as a `data:image/...;base64,` URL.
pub const MAX_BANNER_BYTES: usize = 192 * 1024;

/// A profile banner, as sent in [`AppMessage::Profile`]:
///
/// - `color:#rrggbb`
/// - `gradient:#rrggbb,#rrggbb,<angle in degrees>`
/// - a picture: `data:image/webp;base64,...` (or png, jpeg), at most
///   [`MAX_BANNER_BYTES`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Banner {
    Color(String),
    Gradient { from: String, to: String, angle: u16 },
    Picture(String),
}

fn hex_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Whether a name colour in [`AppMessage::Profile`] is one to use: `#rrggbb`,
/// or `""` for none. Anything else is ignored, keeping the current colour.
pub fn name_color(c: &str) -> bool {
    c.is_empty() || hex_color(c)
}

impl Banner {
    /// Reads a banner, or None if it isn't one this version understands.
    pub fn parse(s: &str) -> Option<Banner> {
        if let Some(c) = s.strip_prefix("color:") {
            return hex_color(c).then(|| Banner::Color(c.to_owned()));
        }
        if let Some(g) = s.strip_prefix("gradient:") {
            let mut parts = g.split(',');
            let (from, to, angle) = (parts.next()?, parts.next()?, parts.next()?.parse::<u16>().ok()?);
            return (hex_color(from) && hex_color(to) && angle < 360 && parts.next().is_none())
                .then(|| Banner::Gradient { from: from.to_owned(), to: to.to_owned(), angle });
        }
        let picture = ["data:image/webp;base64,", "data:image/png;base64,", "data:image/jpeg;base64,"]
            .iter()
            .any(|p| s.starts_with(p));
        (picture && s.len() <= MAX_BANNER_BYTES).then(|| Banner::Picture(s.to_owned()))
    }

    pub fn encode(&self) -> String {
        match self {
            Banner::Color(c) => format!("color:{c}"),
            Banner::Gradient { from, to, angle } => format!("gradient:{from},{to},{angle}"),
            Banner::Picture(p) => p.clone(),
        }
    }
}

/// Longest custom status text, in characters.
pub const MAX_STATUS_CHARS: usize = 80;

/// A custom status: a short line, with an optional emoji, shown with the
/// sender's name until it ends or they change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CustomStatus {
    /// At most [`MAX_STATUS_CHARS`].
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emoji: Option<String>,
    /// When it ends, in milliseconds since the epoch; `None` keeps it until
    /// it's changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

pub fn encode_bytes(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn decode_bytes(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| Error::BadEnvelope)
}

/// Serializes a value as one frame: a 4-byte big-endian length, then JSON.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(value).map_err(|_| Error::BadEnvelope)?;
    if json.len() > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Reads the length prefix of a frame.
pub fn frame_len(header: [u8; 4]) -> Result<usize> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    Ok(len)
}

pub fn decode_frame_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Error::BadEnvelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn frames_round_trip() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let req = Request::Mls { from: cert, group: "ab".into(), message: encode_bytes(b"mls") };
        let frame = encode_frame(&req).unwrap();
        let len = frame_len(frame[..4].try_into().unwrap()).unwrap();
        assert_eq!(len, frame.len() - 4);
        let back: Request = decode_frame_body(&frame[4..]).unwrap();
        assert_eq!(back, req);
        assert!(frame_len(((MAX_FRAME + 1) as u32).to_be_bytes()).is_err());
    }

    #[test]
    fn presence_round_trips() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let req = Request::Presence { from: cert, presence: Presence { state: PresenceState::Busy, ttl: 360 } };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""type":"presence""#) && json.contains(r#""state":"busy""#));
        assert_eq!(serde_json::from_str::<Request>(&json).unwrap(), req);
    }

    #[test]
    fn app_messages_are_tagged() {
        let m = AppMessage::Text { id: "1".into(), body: "hi".into(), sent_at: 5, reply_to: None, mentions: vec![], attachments: vec![], forwarded: false };
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(json, r#"{"t":"text","id":"1","body":"hi","sentAt":5}"#);
        let r: Response = serde_json::from_str(r#"{"type":"ok"}"#).unwrap();
        assert_eq!(r, Response::Ok);
    }

    #[test]
    fn pins_are_tagged() {
        let m = AppMessage::Pin { id: "1".into(), on: true };
        assert_eq!(serde_json::to_string(&m).unwrap(), r#"{"t":"pin","id":"1","on":true}"#);
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn profile_without_avatar_reads_as_none() {
        let old = r##"{"t":"profile","name":"Alice","color":"#c8f542"}"##;
        let m: AppMessage = serde_json::from_str(old).unwrap();
        assert_eq!(
            m,
            AppMessage::Profile { name: "Alice".into(), color: "#c8f542".into(), avatar: None, about: None, status: None, banner: None, name_color: None }
        );
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("avatar"));
    }

    #[test]
    fn profile_from_0_13_has_no_about_or_status() {
        let old = r##"{"t":"profile","name":"Alice","color":"#c8f542","avatar":""}"##;
        let m: AppMessage = serde_json::from_str(old).unwrap();
        let AppMessage::Profile { about, status, .. } = &m else { panic!("expected a profile") };
        assert_eq!((about, status), (&None, &None));
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("about") && !json.contains("status"), "{json}");
    }

    #[test]
    fn banners_parse_and_round_trip() {
        for b in [
            Banner::Color("#c8f542".into()),
            Banner::Gradient { from: "#c8f542".into(), to: "#42d6f5".into(), angle: 135 },
            Banner::Picture("data:image/webp;base64,AAAA".into()),
        ] {
            assert_eq!(Banner::parse(&b.encode()), Some(b));
        }
        for bad in ["color:red", "gradient:#000000,#ffffff", "gradient:#000000,#ffffff,400", "data:text/html;base64,AA", "javascript:x"] {
            assert_eq!(Banner::parse(bad), None, "{bad}");
        }
        let huge = format!("data:image/png;base64,{}", "A".repeat(MAX_BANNER_BYTES));
        assert_eq!(Banner::parse(&huge), None);
        // Older apps leave it out.
        let old = r##"{"t":"profile","name":"Alice","color":"#c8f542"}"##;
        let AppMessage::Profile { banner, .. } = serde_json::from_str::<AppMessage>(old).unwrap() else { panic!() };
        assert_eq!(banner, None);
    }

    #[test]
    fn about_me_and_custom_status_round_trip() {
        let m = AppMessage::Profile {
            name: "Bob".into(),
            color: "#42c8f5".into(),
            avatar: None,
            about: Some("Plays the cello.".into()),
            status: Some(CustomStatus { text: "On holiday".into(), emoji: Some("🌴".into()), until: Some(1_700_000_000_000) }),
            banner: None,
            name_color: None,
        };
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(r#""status":{"text":"On holiday","emoji":"🌴","until":1700000000000}"#), "{json}");
        assert_eq!(serde_json::from_str::<AppMessage>(&json).unwrap(), m);
        // Clearing: an empty About me and an empty status still go on the wire.
        let clear = AppMessage::Profile {
            name: "Bob".into(),
            color: "#42c8f5".into(),
            avatar: None,
            about: Some(String::new()),
            status: Some(CustomStatus { text: String::new(), emoji: None, until: None }),
            banner: None,
            name_color: None,
        };
        let json = serde_json::to_string(&clear).unwrap();
        assert!(json.contains(r#""about":"","status":{"text":""}"#), "{json}");
    }

    #[test]
    fn name_colour_round_trips_and_older_apps_leave_it_out() {
        let m = AppMessage::Profile {
            name: "Dave".into(),
            color: "#42c8f5".into(),
            avatar: None,
            about: None,
            status: None,
            banner: None,
            name_color: Some("#7cb8ff".into()),
        };
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(r##""nameColor":"#7cb8ff""##), "{json}");
        assert_eq!(serde_json::from_str::<AppMessage>(&json).unwrap(), m);
        let old = r##"{"t":"profile","name":"Dave","color":"#42c8f5"}"##;
        let AppMessage::Profile { name_color: got, .. } = serde_json::from_str::<AppMessage>(old).unwrap() else { panic!() };
        assert_eq!(got, None);
        for ok in ["", "#7cb8ff", "#ABCDEF"] {
            assert!(name_color(ok), "{ok}");
        }
        for bad in ["red", "#fff", "#7cb8ffaa", "7cb8ff", "#7cb8fg"] {
            assert!(!name_color(bad), "{bad}");
        }
    }

    #[test]
    fn a_0_13_app_ignores_about_and_status() {
        #[derive(Deserialize, Debug, PartialEq)]
        #[serde(tag = "t", rename_all = "camelCase")]
        enum OldAppMessage {
            Profile { name: String, color: String, avatar: Option<String> },
        }
        let m = AppMessage::Profile {
            name: "Carol".into(),
            color: "#f542c8".into(),
            avatar: None,
            about: Some("Hi".into()),
            status: Some(CustomStatus { text: "Busy".into(), emoji: None, until: None }),
            banner: None,
            name_color: None,
        };
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(
            serde_json::from_str::<OldAppMessage>(&json).unwrap(),
            OldAppMessage::Profile { name: "Carol".into(), color: "#f542c8".into(), avatar: None }
        );
    }
}

#[cfg(test)]
mod rich_tests {
    use super::*;

    #[test]
    fn plain_text_stays_compatible() {
        let old = r#"{"t":"text","id":"m1","body":"hi","sentAt":5}"#;
        let m: AppMessage = serde_json::from_str(old).unwrap();
        let AppMessage::Text { reply_to, mentions, attachments, forwarded, .. } = &m else { panic!() };
        assert!(reply_to.is_none() && mentions.is_empty() && attachments.is_empty() && !forwarded);
        assert_eq!(serde_json::to_string(&m).unwrap(), old);
    }

    #[test]
    fn unknown_kinds_are_ignored() {
        let m: AppMessage = serde_json::from_str(r#"{"t":"somethingNew","x":1}"#).unwrap();
        assert_eq!(m, AppMessage::Unknown);
    }
}

#[cfg(test)]
mod own_tests {
    use super::*;
    use crate::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn own_notes_are_tagged_and_round_trip() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let req = Request::Own { from: cert.clone(), sealed: encode_bytes(b"sealed") };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.starts_with(r#"{"type":"own","from":"#), "{json}");
        assert!(json.ends_with(r#","sealed":"c2VhbGVk"}"#), "{json}");
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
        assert_eq!(back.from(), &cert);
    }

    #[test]
    fn own_notes_fit_in_an_inbox_envelope() {
        // Mailboxes store what they're given without reading it, so a
        // sealed note deposits exactly like an MLS message.
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let req = Request::Own { from: cert, sealed: encode_bytes(&[9; 300]) };
        let bytes = serde_json::to_vec(&req).unwrap();
        let inbox = crate::inbox::InboxKey::derive(&[1; 32], "node").id();
        let env = crate::envelope::Envelope::for_inbox(&inbox, &bytes, 5).unwrap();
        env.validate().unwrap();
        assert_eq!(serde_json::from_slice::<Request>(&env.payload().unwrap()).unwrap(), req);
    }
}

#[cfg(test)]
mod delete_tests {
    use super::*;

    /// `AppMessage` as apps before 0.10 had it, cut down to the parts that
    /// matter here: known kinds and the `Unknown` catch-all.
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(tag = "t", rename_all = "camelCase")]
    enum OldAppMessage {
        Pin { id: String, on: bool },
        #[serde(other)]
        Unknown,
    }

    #[test]
    fn deletes_are_tagged() {
        let m = AppMessage::Delete { id: "m1".into() };
        let json = serde_json::to_string(&m).unwrap();
        assert_eq!(json, r#"{"t":"delete","id":"m1"}"#);
        assert_eq!(serde_json::from_str::<AppMessage>(&json).unwrap(), m);
    }

    #[test]
    fn older_apps_ignore_deletes_and_mailbox_messages() {
        let offer = AppMessage::MailboxOffer(MailboxOffer {
            id: "o1".into(),
            mailbox: "node".into(),
            relay: None,
            limit_bytes: Some(1 << 30),
            keep: Some(crate::mailbox::Keep::Forever),
        });
        let reply = AppMessage::MailboxReply(MailboxReply { id: "o1".into(), accept: true, inbox: Some("x".into()) });
        let stop = AppMessage::MailboxStop { mailbox: "node".into() };
        let call = AppMessage::GroupCall { call: "c1".into(), started_at: 1, at: 2, people: vec!["alice".into()] };
        let deleted = AppMessage::GroupDeleted { at: 3 };
        let left = AppMessage::Left { at: 4 };
        for m in [AppMessage::Delete { id: "m1".into() }, offer, reply, stop, call, deleted, left] {
            let json = serde_json::to_string(&m).unwrap();
            assert_eq!(serde_json::from_str::<OldAppMessage>(&json).unwrap(), OldAppMessage::Unknown, "{json}");
            assert_eq!(serde_json::from_str::<AppMessage>(&json).unwrap(), m);
        }
        // Kinds older apps know still read the same.
        let pin = serde_json::to_string(&AppMessage::Pin { id: "m1".into(), on: true }).unwrap();
        assert_eq!(serde_json::from_str::<OldAppMessage>(&pin).unwrap(), OldAppMessage::Pin { id: "m1".into(), on: true });
    }

    #[test]
    fn mailbox_offers_are_flat() {
        let m = AppMessage::MailboxOffer(MailboxOffer {
            id: "o1".into(),
            mailbox: "node".into(),
            relay: None,
            limit_bytes: None,
            keep: Some(crate::mailbox::Keep::Days(7)),
        });
        assert_eq!(
            serde_json::to_string(&m).unwrap(),
            r#"{"t":"mailboxOffer","id":"o1","mailbox":"node","keep":{"days":7}}"#
        );
    }

}

#[cfg(test)]
mod group_tests {
    use super::*;

    #[test]
    fn delete_permission_is_left_out_when_off() {
        let off = Grant { identity: "bob".into(), add_people: true, ..Default::default() };
        let json = serde_json::to_string(&off).unwrap();
        assert!(!json.contains("deleteGroup"), "{json}");
        let on = Grant { delete_group: true, ..off };
        let json = serde_json::to_string(&on).unwrap();
        assert!(json.contains(r#""deleteGroup":true"#), "{json}");
        assert_eq!(serde_json::from_str::<Grant>(&json).unwrap(), on);
        assert!(!serde_json::from_str::<Grant>(r#"{"identity":"bob"}"#).unwrap().delete_group);
    }

    #[test]
    fn chat_info_without_owner_stays_compatible() {
        let old = r#"{"id":"c","kind":"group","title":"Pals","members":[]}"#;
        let info: ChatInfo = serde_json::from_str(old).unwrap();
        assert!(info.owner.is_none() && info.grants.is_empty());
        assert_eq!(serde_json::to_string(&info).unwrap(), old);
    }

}

#[cfg(test)]
mod call_tests {
    use super::*;
    use crate::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn calls_are_tagged_and_round_trip() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let ring = Request::Ring { from: cert.clone(), chat: "c".into(), call: "k".into() };
        let json = serde_json::to_string(&ring).unwrap();
        assert!(json.contains(r#""type":"ring""#) && json.contains(r#""call":"k""#));
        assert_eq!(serde_json::from_str::<Request>(&json).unwrap(), ring);
        let end = Request::CallEnd { from: cert, call: "k".into(), reason: CallEndReason::Declined };
        let json = serde_json::to_string(&end).unwrap();
        assert!(json.contains(r#""type":"callEnd""#) && json.contains(r#""reason":"declined""#));
        assert_eq!(serde_json::from_str::<Request>(&json).unwrap(), end);

        let m = AppMessage::Call { id: "1".into(), sent_at: 5, outcome: CallOutcome::Missed, duration_ms: 0 };
        assert_eq!(serde_json::to_string(&m).unwrap(), r#"{"t":"call","id":"1","sentAt":5,"outcome":"missed"}"#);
        let m = AppMessage::Call { id: "2".into(), sent_at: 5, outcome: CallOutcome::Answered, duration_ms: 61_000 };
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(r#""durationMs":61000"#));
        assert_eq!(serde_json::from_str::<AppMessage>(&json).unwrap(), m);
    }
}
