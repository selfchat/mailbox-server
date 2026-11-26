//! Voice calls between two devices, from 0.20.
//!
//! 1. The caller sends [`Request::Ring`](crate::dm::Request::Ring) to each of
//!    the friend's devices over [`crate::dm`].
//! 2. The device that answers connects to the caller's device with [`ALPN`],
//!    opens one bi-stream and writes one [`Answer`] frame (framed like
//!    [`crate::dm`]: a 4-byte big-endian length, then JSON). The caller
//!    answers with one [`Answered`] frame. Only the first device to answer
//!    gets [`Answered::Ok`]; the caller tells the others to stop ringing.
//! 3. Both sides then send audio as QUIC datagrams on that connection, each
//!    one an [`AudioPacket`]: [`FRAME_MS`] of Opus at [`SAMPLE_RATE`], mono.
//!    The connection is already encrypted end to end between the two
//!    devices, so the audio needs nothing more.
//! 4. Either side hangs up by closing the connection with [`HANG_UP`].
//!
//! iroh connects the two devices directly when it can and through a relay
//! when it can't; the call works the same either way.
//!
//! ## Group calls, from 0.23
//!
//! A call in a group is a mesh: every device in it has its own call
//! connection, as above, to every other one, at most [`MAX_GROUP_CALL`]
//! people. Each sends its voice, encoded once, on every connection.
//!
//! 1. The caller sends [`Request::Ring`](crate::dm::Request::Ring) with the
//!    group's chat id to every device of every other member. The receiver
//!    checks the chat is a group and the caller is in it.
//! 2. Ringing and answering work as for a direct call, except that each
//!    *person*'s first device to answer gets [`Answered::Joined`]: several
//!    people answer the same call. Their other devices stop ringing.
//! 3. [`Answered::Joined`] lists the devices already in the call. The new
//!    device connects to each of them and sends the same [`Answer`] frame
//!    with the same call id. A device in the call takes an [`Answer`] for
//!    its call from any member of the group, whether or not it rang them,
//!    and replies [`Answered::Joined`] too. Members who didn't answer the
//!    ring (or weren't ringing) join late the same way, through anyone in
//!    the call, using the call id from [`AppMessage::GroupCall`](crate::dm::AppMessage::GroupCall).
//! 4. Two devices that connect to each other at once keep the connection
//!    opened by the device whose id sorts first, and close the other with
//!    [`HANG_UP`].
//! 5. A device in a call with [`MAX_GROUP_CALL`] people already replies
//!    [`Answered::Full`].
//! 6. Hanging up closes all of a device's call connections; the call goes on
//!    for the others. Whoever is in the call sends
//!    [`AppMessage::GroupCall`](crate::dm::AppMessage::GroupCall) in the
//!    group when someone joins or leaves, so every device shows who's in it.
//!    The last one to leave sends it with nobody in the call, then
//!    [`AppMessage::Call`](crate::dm::AppMessage::Call) for the record.
//! 7. Each device tells the others when its microphone or sound is off,
//!    and that it's hanging up, with a [`StatusPacket`] datagram (also in
//!    direct calls).
//!
//! ## Why a call is relayed, from 0.25
//!
//! Each device also sends a [`NetworkPacket`] now and then: what it knows
//! about its own network (whether UDP gets out, whether its router is a
//! strict NAT, whether it's on Tailscale). Together with its own, a device
//! can say why a connection goes through a relay: one side's network, both
//! routers, or neither. It says nothing about where the device is.

use serde::{Deserialize, Serialize};

use crate::identity::DeviceCert;

/// ALPN for a voice call, version 1.
pub const ALPN: &[u8] = b"selfchat/call/1";

/// Audio sample rate, in Hz.
pub const SAMPLE_RATE: u32 = 48_000;
/// Audio in one packet, in milliseconds.
pub const FRAME_MS: u32 = 20;
/// Samples in one packet.
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE * FRAME_MS / 1000) as usize;

/// Close code for hanging up.
pub const HANG_UP: u32 = 0;
/// Close code when the call couldn't go on (no audio for too long).
pub const LOST: u32 = 1;

/// The most people in one group call. A mesh doesn't scale past this:
/// larger calls are for community voice rooms.
pub const MAX_GROUP_CALL: usize = 5;

/// Largest Opus payload in one packet. Far above what 20 ms of voice needs,
/// and small enough for a datagram through a relay.
pub const MAX_PAYLOAD: usize = 1000;

/// "I'm answering this call", the first frame on a call connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    /// The answering device. The caller checks it names the device that
    /// connected and belongs to the person it called.
    pub from: DeviceCert,
    /// The call id from the ring.
    pub call: String,
}

/// The reply to an [`Answer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Answered {
    /// You have the call. Audio starts now.
    Ok,
    /// The call is over, or another device answered first.
    Gone,
    /// From 0.23, in a group call: you're in. Audio starts now. `devices`
    /// are the others already in the call (not counting you and the device
    /// replying): connect to each of them too.
    Joined { devices: Vec<CallDevice> },
    /// From 0.23: the group call already has [`MAX_GROUP_CALL`] people.
    Full,
}

/// A device in a group call, so a new device can connect to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallDevice {
    /// The device's certificate: which device and whose it is.
    pub cert: DeviceCert,
    /// Where it was reached, as iroh addresses, so connecting doesn't wait
    /// for a lookup. May be empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
}

/// The kind byte that starts an [`AudioPacket`].
const AUDIO: u8 = 1;

/// One datagram of audio: a kind byte (1), a 4-byte big-endian sequence
/// number, then the Opus payload. The sequence number goes up by one per
/// packet, so the receiver can put packets back in order and notice ones
/// that were lost. Datagrams of an unknown kind are ignored, so later
/// versions can add more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioPacket<'a> {
    pub seq: u32,
    pub opus: &'a [u8],
}

impl<'a> AudioPacket<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.opus.len());
        out.push(AUDIO);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(self.opus);
        out
    }

    /// `None` for a datagram of another kind, or one that's too short or
    /// too long.
    pub fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = datagram.split_first()?;
        if kind != AUDIO || rest.len() < 4 || rest.len() - 4 > MAX_PAYLOAD {
            return None;
        }
        let seq = u32::from_be_bytes(rest[..4].try_into().ok()?);
        Some(Self { seq, opus: &rest[4..] })
    }
}

/// The kind byte that starts a [`StatusPacket`].
const STATUS: u8 = 2;
const STATUS_MUTED: u8 = 1;
const STATUS_SOUND_OFF: u8 = 2;
const STATUS_LEAVING: u8 = 4;

/// From 0.23: one datagram telling the other side your state: a kind byte
/// (2), then one byte of flags. Sent when it changes, and now and then
/// while it holds, since datagrams can be lost. Apps before 0.23 ignore it
/// (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusPacket {
    /// Your microphone is off.
    pub muted: bool,
    /// You turned off sound: you hear nobody.
    pub sound_off: bool,
    /// You're hanging up, sent just before closing a group call's
    /// connections, so people hanging up at the same moment each know
    /// whether they're the last to leave.
    pub leaving: bool,
}

impl StatusPacket {
    pub fn encode(&self) -> [u8; 2] {
        let mut flags = 0;
        if self.muted {
            flags |= STATUS_MUTED;
        }
        if self.sound_off {
            flags |= STATUS_SOUND_OFF;
        }
        if self.leaving {
            flags |= STATUS_LEAVING;
        }
        [STATUS, flags]
    }

    /// `None` for a datagram of another kind or the wrong length. Flags this
    /// version doesn't know are ignored.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [STATUS, flags] => Some(Self {
                muted: flags & STATUS_MUTED != 0,
                sound_off: flags & STATUS_SOUND_OFF != 0,
                leaving: flags & STATUS_LEAVING != 0,
            }),
            _ => None,
        }
    }
}

/// The kind byte that starts a [`NetworkPacket`].
const NETWORK: u8 = 3;
const NET_UDP_KNOWN: u8 = 1;
const NET_UDP: u8 = 2;
const NET_NAT_KNOWN: u8 = 4;
const NET_STRICT_NAT: u8 = 8;
const NET_TAILSCALE: u8 = 16;

/// From 0.25: one datagram telling the other side about your network, so
/// both can tell why the call is relayed: a kind byte (3), then one byte of
/// flags. Sent now and then, since datagrams can be lost and networks
/// change. Apps before 0.25 ignore it (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkPacket {
    /// UDP gets out of your network, which direct connections need. `None`
    /// until your device has checked.
    pub udp: Option<bool>,
    /// Your router gives each connection a different outside address (a
    /// strict or carrier-grade NAT), which hole punching can't get through
    /// when the other side has one too. `None` until known.
    pub strict_nat: Option<bool>,
    /// You're on Tailscale, which connects its devices directly.
    pub tailscale: bool,
}

impl NetworkPacket {
    pub fn encode(&self) -> [u8; 2] {
        let mut flags = 0;
        if let Some(udp) = self.udp {
            flags |= NET_UDP_KNOWN;
            if udp {
                flags |= NET_UDP;
            }
        }
        if let Some(strict) = self.strict_nat {
            flags |= NET_NAT_KNOWN;
            if strict {
                flags |= NET_STRICT_NAT;
            }
        }
        if self.tailscale {
            flags |= NET_TAILSCALE;
        }
        [NETWORK, flags]
    }

    /// `None` for a datagram of another kind or the wrong length. Flags this
    /// version doesn't know are ignored.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [NETWORK, flags] => Some(Self {
                udp: (flags & NET_UDP_KNOWN != 0).then_some(flags & NET_UDP != 0),
                strict_nat: (flags & NET_NAT_KNOWN != 0).then_some(flags & NET_STRICT_NAT != 0),
                tailscale: flags & NET_TAILSCALE != 0,
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::{decode_frame_body, encode_frame};
    use crate::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn audio_packets_round_trip() {
        let p = AudioPacket { seq: 0x0102_0304, opus: &[9, 8, 7] };
        let bytes = p.encode();
        assert_eq!(bytes, vec![1, 1, 2, 3, 4, 9, 8, 7]);
        assert_eq!(AudioPacket::decode(&bytes), Some(p));
    }

    #[test]
    fn other_datagrams_are_ignored() {
        assert_eq!(AudioPacket::decode(&[]), None);
        assert_eq!(AudioPacket::decode(&[1, 0, 0]), None);
        assert_eq!(AudioPacket::decode(&[2, 0, 0, 0, 1, 5]), None);
        let big = AudioPacket { seq: 1, opus: &[0; MAX_PAYLOAD + 1] }.encode();
        assert_eq!(AudioPacket::decode(&big), None);
    }

    #[test]
    fn answers_are_framed_json() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let a = Answer { from: cert, call: "k".into() };
        let frame = encode_frame(&a).unwrap();
        assert_eq!(decode_frame_body::<Answer>(&frame[4..]).unwrap(), a);
        assert_eq!(serde_json::to_string(&Answered::Gone).unwrap(), r#"{"type":"gone"}"#);
    }

    #[test]
    fn status_packets_round_trip() {
        let p = StatusPacket { muted: true, sound_off: false, leaving: true };
        assert_eq!(p.encode(), [2, 5]);
        assert_eq!(StatusPacket::decode(&p.encode()), Some(p));
        // Audio isn't a status, and a status isn't audio.
        assert_eq!(StatusPacket::decode(&[1, 0, 0, 0, 1, 5]), None);
        assert_eq!(AudioPacket::decode(&p.encode()), None);
        // Flags from a later version are ignored.
        assert_eq!(StatusPacket::decode(&[2, 0x80]), Some(StatusPacket::default()));
    }

    #[test]
    fn network_packets_round_trip() {
        let p = NetworkPacket { udp: Some(true), strict_nat: Some(true), tailscale: false };
        assert_eq!(p.encode(), [3, 1 | 2 | 4 | 8]);
        assert_eq!(NetworkPacket::decode(&p.encode()), Some(p));
        // Not checked yet is told apart from no.
        let unknown = NetworkPacket::default();
        assert_eq!(unknown.encode(), [3, 0]);
        assert_eq!(NetworkPacket::decode(&[3, 1]).unwrap().udp, Some(false));
        assert_eq!(NetworkPacket::decode(&[3, 0]).unwrap().udp, None);
        // It isn't a status or audio, and they aren't it.
        assert_eq!(StatusPacket::decode(&p.encode()), None);
        assert_eq!(AudioPacket::decode(&p.encode()), None);
        assert_eq!(NetworkPacket::decode(&[2, 1]), None);
        // Flags from a later version are ignored.
        assert_eq!(NetworkPacket::decode(&[3, 0x80]), Some(NetworkPacket::default()));
    }

    #[test]
    fn group_call_replies_are_framed_json() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let joined = Answered::Joined { devices: vec![CallDevice { cert, addrs: vec!["1.2.3.4:5".into()] }] };
        let frame = encode_frame(&joined).unwrap();
        assert_eq!(decode_frame_body::<Answered>(&frame[4..]).unwrap(), joined);
        assert_eq!(serde_json::to_string(&Answered::Full).unwrap(), r#"{"type":"full"}"#);
        // Replies from 0.20 still read.
        assert_eq!(serde_json::from_str::<Answered>(r#"{"type":"ok"}"#).unwrap(), Answered::Ok);
    }

    #[test]
    fn a_frame_is_twenty_milliseconds() {
        assert_eq!(FRAME_SAMPLES, 960);
    }
}
