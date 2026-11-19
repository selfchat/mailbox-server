//! Fixed sizes, so a mailbox can't tell messages or files apart by length.
//!
//! **Messages.** An inbox envelope ([`crate::envelope::Envelope::for_inbox`])
//! carries its payload padded to one of [`MESSAGE_SIZES`]: a 4-byte
//! big-endian length, the payload, then zeros. A short note and a long
//! paragraph both arrive as 1 KiB. Mailboxes refuse inbox envelopes of any
//! other size.
//!
//! **Files.** Before encrypting a file, the sender pads it with zeros to
//! [`file_size`] bytes. The size before padding travels inside the
//! encrypted message ([`crate::dm::Attachment::size`]), so the recipient
//! cuts the padding off after decrypting. The padded size reveals only
//! about the top few bits of the real one, and adds at most about 12%.
//! Files are still sent in [`crate::node::PART_BYTES`] pieces.

use crate::error::{Error, Result};

const KIB: usize = 1024;

/// Every size an inbox envelope's ciphertext may have, smallest first.
pub const MESSAGE_SIZES: [usize; 5] = [KIB, 4 * KIB, 16 * KIB, 64 * KIB, 256 * KIB];

/// Largest payload one padded message holds.
pub const MAX_MESSAGE_PAYLOAD: usize = 256 * KIB - 4;

/// Smallest padded file.
pub const MIN_FILE_SIZE: u64 = 4 * KIB as u64;

/// Pads `payload` to the smallest size in [`MESSAGE_SIZES`] that fits it.
pub fn pad_message(payload: &[u8]) -> Result<Vec<u8>> {
    let need = payload.len() + 4;
    let size = *MESSAGE_SIZES.iter().find(|s| **s >= need).ok_or(Error::TooLarge)?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(size, 0);
    Ok(out)
}

/// The payload of a padded message. Refuses wrong sizes and padding that
/// isn't all zeros.
pub fn unpad_message(padded: &[u8]) -> Result<&[u8]> {
    if !MESSAGE_SIZES.contains(&padded.len()) {
        return Err(Error::BadEnvelope);
    }
    let len = u32::from_be_bytes(padded[..4].try_into().expect("4 bytes")) as usize;
    let end = 4usize.checked_add(len).filter(|e| *e <= padded.len()).ok_or(Error::BadEnvelope)?;
    if padded[end..].iter().any(|b| *b != 0) {
        return Err(Error::BadEnvelope);
    }
    Ok(&padded[4..end])
}

/// Whether `len` is one of [`MESSAGE_SIZES`].
pub fn is_message_size(len: usize) -> bool {
    MESSAGE_SIZES.contains(&len)
}

/// The size to pad a file of `len` bytes to before encrypting it: at least
/// [`MIN_FILE_SIZE`], then rounded up so only the top bits of the size are
/// kept (the Padmé rule: a size with E bits keeps about log2(E) + 1 of them).
pub fn file_size(len: u64) -> u64 {
    let len = len.max(MIN_FILE_SIZE);
    let e = 63 - len.leading_zeros() as u64; // floor(log2 len)
    let s = 64 - e.leading_zeros() as u64; // floor(log2 e) + 1
    let mask = (1u64 << (e - s)) - 1;
    (len + mask) & !mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_in_fixed_sizes() {
        for len in [0, 1, 1020, 1021, 5000, 70_000, MAX_MESSAGE_PAYLOAD] {
            let payload = vec![0xAB; len];
            let padded = pad_message(&payload).unwrap();
            assert!(is_message_size(padded.len()), "{len} -> {}", padded.len());
            assert_eq!(unpad_message(&padded).unwrap(), payload.as_slice());
        }
        assert_eq!(pad_message(&[1; 1020]).unwrap().len(), 1024);
        assert_eq!(pad_message(&[1; 1021]).unwrap().len(), 4096);
        assert_eq!(pad_message(&vec![0; MAX_MESSAGE_PAYLOAD + 1]), Err(Error::TooLarge));
    }

    #[test]
    fn rejects_bad_padding() {
        let mut padded = pad_message(b"hi").unwrap();
        assert!(unpad_message(&padded[..1000]).is_err(), "wrong size");
        padded[100] = 1;
        assert!(unpad_message(&padded).is_err(), "padding must be zeros");
        let mut long = pad_message(b"hi").unwrap();
        long[..4].copy_from_slice(&5000u32.to_be_bytes());
        assert!(unpad_message(&long).is_err(), "length past the end");
    }

    #[test]
    fn file_sizes_are_coarse_and_cheap() {
        assert_eq!(file_size(0), MIN_FILE_SIZE);
        assert_eq!(file_size(4096), 4096);
        for len in [4097u64, 10_000, 1_000_000, 123_456_789, 2 << 30] {
            let p = file_size(len);
            assert!(p >= len && (p - len) as f64 <= len as f64 * 0.12, "{len} -> {p}");
            assert_eq!(file_size(p), p, "padding twice changes nothing");
        }
        // Many sizes share one padded size.
        assert_eq!(file_size(1_000_000), file_size(1_010_000));
    }
}
