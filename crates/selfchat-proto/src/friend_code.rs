//! Adding a friend with a 6-digit code instead of a link.
//!
//! You ask for a code; your device publishes your friend link (and your
//! name, so the other side can check it's you) to the Mainline DHT under a
//! key derived from the code. Your friend types the code, finds the record,
//! sees your name, and adds you with the link inside. Codes expire after
//! [`CODE_SECS`]; a record past its `x=` time is ignored.
//!
//! Six digits are easy to read out, but anyone who guesses a live code can
//! read the link (the same link you'd share anyway) or publish their own
//! under it. That's why the app always shows whose code it found, and asks
//! before adding them.

use rand::{rngs::OsRng, RngCore};

/// Name of the DHT record holding the link.
pub const RECORD_NAME: &str = "_selfchat_friend";
/// How long a friend code works.
pub const CODE_SECS: u32 = 15 * 60;
/// Each TXT string holds at most this much of the link (`l0=`, `l1=`, …).
pub const LINK_PART: usize = 200;

/// A fresh 6-digit code, like `482913`.
pub fn new_code() -> String {
    let mut bytes = [0u8; 4];
    OsRng.fill_bytes(&mut bytes);
    format!("{:06}", u32::from_le_bytes(bytes) % 1_000_000)
}

/// Accepts what someone typed (`482 913`, `482-913`). Returns the 6 digits,
/// or None if it can't be a code.
pub fn normalize(input: &str) -> Option<String> {
    let digits: String = input.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    (digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit())).then_some(digits)
}

/// The secret key the record is published under.
pub fn rendezvous_secret(code: &str) -> [u8; 32] {
    blake3::derive_key("selfchat/friend-code/v1", code.as_bytes())
}

/// The record's TXT strings: name, expiry (ms since the epoch), and the
/// link in parts.
pub fn record(link: &str, name: &str, expires_at: i64) -> Vec<String> {
    let mut txt = vec![format!("n={}", name.chars().take(64).collect::<String>()), format!("x={expires_at}")];
    let chars: Vec<char> = link.chars().collect();
    for (i, part) in chars.chunks(LINK_PART).enumerate() {
        txt.push(format!("l{i}={}", part.iter().collect::<String>()));
    }
    txt
}

/// What a record says: (link, name, expires_at).
pub fn read_record(txt: &[String]) -> Option<(String, String, i64)> {
    let field = |k: &str| txt.iter().find_map(|t| t.strip_prefix(&format!("{k}=")).map(str::to_owned));
    let expires_at = field("x")?.parse().ok()?;
    let mut link = String::new();
    for i in 0.. {
        match field(&format!("l{i}")) {
            Some(part) => link.push_str(&part),
            None => break,
        }
    }
    (!link.is_empty()).then(|| (link, field("n").unwrap_or_default(), expires_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits_and_typing_is_forgiving() {
        for _ in 0..50 {
            let c = new_code();
            assert_eq!(c.len(), 6);
            assert_eq!(normalize(&c).as_deref(), Some(c.as_str()));
        }
        assert_eq!(normalize("482 913").as_deref(), Some("482913"));
        assert_eq!(normalize("482-913").as_deref(), Some("482913"));
        assert_eq!(normalize("48291"), None);
        assert_eq!(normalize("48291a"), None);
    }

    #[test]
    fn long_links_survive_the_record() {
        let link = "selfchat://add/".to_owned() + &"x".repeat(450);
        let txt = record(&link, "Alice", 123);
        assert!(txt.iter().all(|t| t.len() <= 255));
        assert_eq!(read_record(&txt), Some((link, "Alice".into(), 123)));
        assert_eq!(read_record(&["x=1".into()]), None);
    }
}
