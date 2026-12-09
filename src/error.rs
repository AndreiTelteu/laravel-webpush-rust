//! Typed errors of the Web Push client.
//!
//! Everything a push service answers, including transport failures and timeouts, is a
//! [`SendReport`](crate::SendReport), not an error. An [`Error`] means the request could not be
//! built at all.

/// Result type used across the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that keeps a push message from being sent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The subscription is unusable: a bad endpoint, a `p256dh` key that is not an uncompressed
    /// P-256 point or an `auth` secret that is not 16 bytes.
    #[error("Invalid push subscription: {0}")]
    Subscription(String),
    /// The subscription asks for a content coding this crate does not know.
    #[error("Unsupported content encoding `{0}`: only aes128gcm (and aesgcm, sent as aes128gcm) is supported")]
    UnsupportedContentEncoding(String),
    /// The VAPID keys cannot be read or used, or the VAPID subject is missing.
    #[error("Invalid VAPID configuration: {0}")]
    Vapid(String),
    /// The payload is larger than one aes128gcm record can carry.
    #[error("The push payload is {size} bytes; the maximum is {max} bytes")]
    PayloadTooLarge {
        /// The size of the payload.
        size: usize,
        /// The largest payload a push service must accept.
        max: usize,
    },
    /// The message cannot be turned into a payload.
    #[error("Invalid Web Push message: {0}")]
    Message(String),
    /// A declarative message lacks a required field: `title` or `navigate` (the PHP
    /// `MessageValidationFailed`).
    #[error("Invalid Web Push message: {0}")]
    MessageValidation(String),
    /// TTL, urgency or topic is not valid (RFC 8030).
    #[error("Invalid Web Push options: {0}")]
    Options(String),
    /// The payload could not be encrypted.
    #[error("Web Push encryption failed: {0}")]
    Encryption(String),
    /// The client cannot be built, for example because of an invalid padding or proxy setting.
    #[error("Invalid Web Push configuration: {0}")]
    Config(String),
}
