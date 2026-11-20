//! Short codes people read out or type: device codes ([`crate::link`]) and
//! friend codes ([`crate::friend_code`]). 8 characters, shown `7KQ2-M9XD`:
//! 40 bits.

use rand::{rngs::OsRng, RngCore};

/// No 0/O or 1/I, so codes read aloud or typed don't get mixed up. 32
/// letters, so each random byte maps to one evenly.
pub const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// A fresh code, shown as `XXXX-XXXX`.
pub fn new_code() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let chars: String = bytes.iter().map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

/// Accepts what someone typed: any case, with or without the dash or
/// spaces. Returns the canonical `XXXX-XXXX`, or None if it can't be a code.
pub fn normalize(input: &str) -> Option<String> {
    let chars: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if chars.len() != 8 || !chars.bytes().all(|b| ALPHABET.contains(&b)) {
        return None;
    }
    Some(format!("{}-{}", &chars[..4], &chars[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_normalize() {
        for _ in 0..50 {
            let code = new_code();
            assert_eq!(code.len(), 9);
            assert_eq!(normalize(&code.to_lowercase().replace('-', " ")), Some(code.clone()));
        }
        assert_eq!(normalize("7kq2 m9xd").as_deref(), Some("7KQ2-M9XD"));
        assert_eq!(normalize(" 7KQ2M9XD ").as_deref(), Some("7KQ2-M9XD"));
        assert_eq!(normalize("7KQ2-M9X"), None);
        assert_eq!(normalize("7KQ2-M9X!"), None);
        // Codes never contain 0, 1, I or O, so they can't be mixed up.
        assert_eq!(normalize("0K12-M9XD"), None);
    }
}
