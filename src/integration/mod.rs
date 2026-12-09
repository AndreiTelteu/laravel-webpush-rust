//! The Laravel Rust integration, behind the `laravel` feature.
//!
//! Everything that touches the framework's API lives in this module so beta changes stay local.
//! The core ([`crate::WebPushClient`], [`crate::WebPushMessage`], [`crate::Subscription`]) never
//! depends on it.

mod channel;
mod command;
mod config;
mod models;
mod provider;
mod subscriptions;

pub use channel::{WebPush, WebPushNotificationFailed, WebPushNotificationSent, WebPushRoute};
pub use config::WebPushConfig;
pub use models::PushSubscription;
pub use provider::WebPushServiceProvider;
pub use subscriptions::HasPushSubscriptions;
