use thiserror::Error;

/// Protocol errors. Messages are plain words; apps may show them as is.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("Those recovery words don't look right. Check each word and try again.")]
    InvalidRecoveryWords,

    #[error("That link isn't a selfchat friend link.")]
    InvalidFriendLink,

    #[error("That link isn't a selfchat pairing link.")]
    InvalidPairingLink,

    #[error("This message isn't in a format selfchat understands.")]
    BadEnvelope,

    #[error("This message is too large.")]
    TooLarge,

    #[error("This history has been changed or is out of order.")]
    BrokenHistory,

    #[error("A signature doesn't match.")]
    BadSignature,
}

pub type Result<T> = std::result::Result<T, Error>;
