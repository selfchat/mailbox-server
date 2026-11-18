//! Identity records: where to reach a person.
//!
//! Each identity publishes one record to the Mainline DHT, signed by its
//! identity key (a pkarr signed packet). It lists the person's devices
//! (their iroh endpoint ids) and personal nodes. Friends' apps read it to
//! deliver to every device and node.
//!
//! The record is a set of TXT strings under the name [`RECORD_NAME`]:
//!
//! ```text
//! v=1
//! d=<device id, base64url>      one per device
//! n=<personal node URL or id>   one per personal node
//! ```
//!
//! A pkarr DNS packet holds at most 1,000 bytes; [`IdentityRecord::to_txt`]
//! refuses records that would not fit.

use crate::error::{Error, Result};
use crate::identity::IdentityId;

pub const RECORD_NAME: &str = "_selfchat";

/// Rough DNS size of one TXT record: the string plus name pointer, type,
/// class, TTL and length fields.
const TXT_OVERHEAD: usize = 13;
/// Budget for the TXT strings, leaving room for the DNS header.
const MAX_TXT_BYTES: usize = 980;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityRecord {
    /// Device endpoint ids, base64url.
    pub devices: Vec<String>,
    /// Personal nodes: a URL like `https://node.example.com`, or an iroh id.
    pub nodes: Vec<String>,
}

impl IdentityRecord {
    pub fn to_txt(&self) -> Result<Vec<String>> {
        let mut out = vec!["v=1".to_string()];
        out.extend(self.devices.iter().map(|d| format!("d={d}")));
        out.extend(self.nodes.iter().map(|n| format!("n={n}")));
        let size: usize = out.iter().map(|s| s.len() + TXT_OVERHEAD).sum();
        if size > MAX_TXT_BYTES || out.iter().any(|s| s.len() > 255) {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }

    /// Parses TXT strings. Unknown keys are ignored so newer records stay
    /// readable; devices that aren't valid keys are dropped.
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

    #[test]
    fn round_trip_and_size_limit() {
        let record = IdentityRecord {
            devices: (0..8).map(|_| DeviceKey::generate().public().encode()).collect(),
            nodes: vec!["https://node.example.com".into(), "https://home.example.org:7480".into()],
        };
        let txt = record.to_txt().unwrap();
        assert_eq!(IdentityRecord::from_txt(&txt).unwrap(), record);

        let too_big = IdentityRecord {
            devices: (0..20).map(|_| DeviceKey::generate().public().encode()).collect(),
            nodes: vec![],
        };
        assert_eq!(too_big.to_txt(), Err(Error::TooLarge));
    }

    #[test]
    fn ignores_unknown_and_bad_entries() {
        let dev = DeviceKey::generate().public().encode();
        let txt = ["v=1".to_string(), format!("d={dev}"), "d=not-a-key".into(), "x=future".into()];
        let r = IdentityRecord::from_txt(&txt).unwrap();
        assert_eq!(r.devices, vec![dev]);
        assert!(IdentityRecord::from_txt(&["d=x"]).is_err());
    }
}
