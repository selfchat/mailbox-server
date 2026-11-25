//! Identity records: where to reach a person.
//!
//! Each identity publishes one record to the Mainline DHT, signed by its
//! identity key (a pkarr signed packet). It lists the person's devices
//! (their iroh endpoint ids) and the mailboxes that hold their mail.
//! Friends' apps read it to deliver to every device, and to a mailbox when
//! the devices are offline.
//!
//! The record is a set of TXT strings under the name [`RECORD_NAME`]:
//!
//! ```text
//! v=1
//! d=<device id, base64url>          one per device
//! n=<mailbox server id or URL>      one per mailbox server of the person's own
//! m=<inbox id> <mailbox id>         one per mailbox, in the order to try
//! x=<new> <at> <old sig> <new sig>   once, after the person replaced their words
//! ```
//!
//! `x=` (from 0.18) says the account moved to a new identity key
//! ([`crate::key_change`]). A record with it lists nothing else; apps that
//! find it check both signatures, move their friend to the new key and
//! look that up instead.
//!
//! `m=` (from 0.10) is the ordered list of mailboxes: the person's own
//! mailbox servers and built-in mailboxes first, then friends' mailboxes they
//! accepted. Each names the person's inbox there ([`crate::inbox`]), so a
//! sender deposits a v2 envelope ([`crate::envelope::Envelope::for_inbox`])
//! and tries the next mailbox if one is full or offline. Apps before 0.10
//! ignore `m=` and keep depositing by identity to the `n=` mailboxes, so keep
//! listing your own mailbox servers under `n=` as well.
//!
//! A pkarr DNS packet holds at most 1,000 bytes; [`IdentityRecord::to_txt`]
//! refuses records that would not fit. Four devices, two `n=` entries and five
//! mailboxes fit.

use crate::error::{Error, Result};
use crate::identity::IdentityId;
use crate::inbox;

pub const RECORD_NAME: &str = "_selfchat";

/// Rough DNS size of one TXT record: the string plus name pointer, type,
/// class, TTL and length fields.
const TXT_OVERHEAD: usize = 13;
/// Budget for the TXT strings, leaving room for the DNS header.
const MAX_TXT_BYTES: usize = 980;

/// One mailbox that holds the person's mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxEntry {
    /// The person's inbox id on this mailbox.
    pub inbox: String,
    /// The mailbox's iroh id, base64url.
    pub mailbox: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityRecord {
    /// Device endpoint ids, base64url.
    pub devices: Vec<String>,
    /// The person's own mailbox servers: a URL like
    /// `https://mailbox.example.com`, or an iroh id. Read by apps before 0.10.
    pub nodes: Vec<String>,
    /// Every mailbox, in the order senders should try them.
    pub mailboxes: Vec<MailboxEntry>,
    /// The account moved to a new key: the `x=` entry, as written. Read it
    /// with [`crate::key_change::KeyChange::from_record`], which checks it.
    pub moved: Option<String>,
}

impl IdentityRecord {
    pub fn to_txt(&self) -> Result<Vec<String>> {
        let mut out = vec!["v=1".to_string()];
        out.extend(self.devices.iter().map(|d| format!("d={d}")));
        out.extend(self.nodes.iter().map(|n| format!("n={n}")));
        for m in &self.mailboxes {
            if !inbox::valid_id(&m.inbox) || m.mailbox.is_empty() || m.mailbox.contains(' ') {
                return Err(Error::BadEnvelope);
            }
            out.push(format!("m={} {}", m.inbox, m.mailbox));
        }
        if let Some(x) = &self.moved {
            out.push(format!("x={x}"));
        }
        let size: usize = out.iter().map(|s| s.len() + TXT_OVERHEAD).sum();
        if size > MAX_TXT_BYTES || out.iter().any(|s| s.len() > 255) {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }

    /// Parses TXT strings. Unknown keys are ignored so newer records stay
    /// readable; devices that aren't valid keys and malformed mailboxes are
    /// dropped. Mailboxes keep their order; a repeated mailbox keeps its
    /// first place.
    pub fn from_txt<S: AsRef<str>>(txt: &[S]) -> Result<Self> {
        if !txt.iter().any(|s| s.as_ref() == "v=1") {
            return Err(Error::BadEnvelope);
        }
        let mut record = Self::default();
        for s in txt {
            match s.as_ref().split_once('=') {
                Some(("d", d)) if IdentityId::decode(d).is_some() => {
                    if !record.devices.iter().any(|x| x == d) {
                        record.devices.push(d.to_string());
                    }
                }
                Some(("n", n)) if !n.is_empty() => record.nodes.push(n.to_string()),
                Some(("m", m)) => {
                    let Some((inbox, mailbox)) = m.split_once(' ') else { continue };
                    if inbox::valid_id(inbox) && !mailbox.is_empty() && !record.mailboxes.iter().any(|x| x.mailbox == mailbox) {
                        record.mailboxes.push(MailboxEntry { inbox: inbox.into(), mailbox: mailbox.into() });
                    }
                }
                Some(("x", x)) if !x.is_empty() && record.moved.is_none() => record.moved = Some(x.to_string()),
                _ => {}
            }
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKey;
    use crate::inbox::InboxKey;

    fn mailbox(n: u8) -> MailboxEntry {
        let mailbox = DeviceKey::generate().public().encode();
        MailboxEntry { inbox: InboxKey::derive(&[n; 32], &mailbox).id(), mailbox }
    }

    #[test]
    fn round_trip_and_size_limit() {
        let record = IdentityRecord {
            devices: (0..8).map(|_| DeviceKey::generate().public().encode()).collect(),
            nodes: vec!["https://mailbox.example.com".into(), "https://home.example.org:7480".into()],
            mailboxes: vec![],
            moved: None,
        };
        let txt = record.to_txt().unwrap();
        assert_eq!(IdentityRecord::from_txt(&txt).unwrap(), record);

        let too_big = IdentityRecord {
            devices: (0..20).map(|_| DeviceKey::generate().public().encode()).collect(),
            ..Default::default()
        };
        assert_eq!(too_big.to_txt(), Err(Error::TooLarge));
    }

    #[test]
    fn mailboxes_keep_their_order_and_fit() {
        let record = IdentityRecord {
            devices: (0..4).map(|_| DeviceKey::generate().public().encode()).collect(),
            nodes: (0..2).map(|_| DeviceKey::generate().public().encode()).collect(),
            mailboxes: (0..5).map(mailbox).collect(),
            moved: None,
        };
        let txt = record.to_txt().unwrap();
        assert_eq!(IdentityRecord::from_txt(&txt).unwrap(), record);
        let mut bad = record.clone();
        bad.mailboxes[0].inbox = "nope".into();
        assert!(bad.to_txt().is_err());
    }

    #[test]
    fn older_apps_still_see_devices_and_nodes() {
        // What apps before 0.10 parse: they only know d= and n=.
        let record = IdentityRecord {
            devices: vec![DeviceKey::generate().public().encode()],
            nodes: vec![DeviceKey::generate().public().encode()],
            mailboxes: vec![mailbox(1), mailbox(2)],
            moved: None,
        };
        let txt = record.to_txt().unwrap();
        let old: Vec<&String> = txt.iter().filter(|s| s.starts_with("d=") || s.starts_with("n=") || *s == "v=1").collect();
        assert_eq!(old.len(), 3);
        let parsed_like_0_9 = IdentityRecord::from_txt(&old).unwrap();
        assert_eq!(parsed_like_0_9.devices, record.devices);
        assert_eq!(parsed_like_0_9.nodes, record.nodes);
    }

    #[test]
    fn ignores_unknown_and_bad_entries() {
        let dev = DeviceKey::generate().public().encode();
        let good = mailbox(3);
        let txt = [
            "v=1".to_string(),
            format!("d={dev}"),
            "d=not-a-key".into(),
            "x=future".into(),
            "m=bad node".into(),
            "m=nospace".into(),
            format!("m={} {}", good.inbox, good.mailbox),
            format!("m={} {}", mailbox(4).inbox, good.mailbox),
        ];
        let r = IdentityRecord::from_txt(&txt).unwrap();
        assert_eq!(r.devices, vec![dev]);
        assert_eq!(r.mailboxes, vec![good]);
        assert!(IdentityRecord::from_txt(&["d=x"]).is_err());
    }

    #[test]
    fn a_moved_record_round_trips() {
        use crate::identity::RecoveryWords;
        use crate::key_change::KeyChange;
        let old = RecoveryWords::generate().identity();
        let new = RecoveryWords::generate().identity();
        let change = KeyChange::sign(&old, &new, 5);
        let record = IdentityRecord { moved: Some(change.to_record()), ..Default::default() };
        let back = IdentityRecord::from_txt(&record.to_txt().unwrap()).unwrap();
        assert_eq!(KeyChange::from_record(&old.id(), back.moved.as_deref().unwrap()).unwrap(), change);
    }
}
