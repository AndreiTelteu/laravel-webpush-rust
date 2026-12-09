//! Web Push notifications for [Laravel Rust](https://laravel.com/rust): VAPID (RFC 8292),
//! `aes128gcm` payload encryption (RFC 8291) and delivery to browser push services (RFC 8030).
//!
//! The crate has two layers:
//!
//! - The **core** ([`WebPushClient`], [`Subscription`], [`VapidKeys`], [`WebPushMessage`],
//!   [`DeclarativeWebPushMessage`], [`Error`]) does not depend on any framework and compiles with
//!   `--no-default-features`. Cryptography uses `ring` only.
//! - The **`laravel` feature** (on by default) adds the integration in `integration`: a config
//!   section, the `WebPushServiceProvider`, the `push_subscriptions` migration and
//!   `PushSubscription` model, the `HasPushSubscriptions` trait, the `WebPush` notification
//!   channel with its sent and failed events, and the `webpush:vapid` command.
//!
//! The VAPID private key and subscription auth secrets are redacted from `Debug` output.

mod client;
mod encoding;
mod encryption;
mod error;
mod message;
mod options;
mod subscription;
mod vapid;

#[cfg(feature = "laravel")]
pub mod integration;

pub use client::{ClientConfig, DEFAULT_CONTENT_TYPE, DEFAULT_TTL, SendReport, WebPushClient};
pub use encryption::{MAX_COMPATIBILITY_PAYLOAD_LENGTH, MAX_PAYLOAD_LENGTH, Padding};
pub use error::{Error, Result};
pub use message::{Action, DeclarativeWebPushMessage, PushMessage, WebPushMessage};
pub use options::{Options, Urgency};
pub use subscription::{ContentEncoding, Subscription};
pub use vapid::{DEFAULT_EXPIRATION, MAX_EXPIRATION, Vapid, VapidKeys};

#[cfg(feature = "laravel")]
pub use integration::{
    HasPushSubscriptions, PushSubscription, WebPush, WebPushConfig, WebPushNotificationFailed, WebPushNotificationSent,
    WebPushRoute, WebPushServiceProvider,
};
