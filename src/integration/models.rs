use ::laravel::db::col;
use ::laravel::model::model;
use ::laravel::time::Timestamp;

use crate::integration::config::WebPushConfig;
use crate::subscription::Subscription;

/// One stored browser subscription of a model (the PHP `PushSubscription`). The table is created by
/// the package's migration.
///
/// `subscribable_type` is the owner's morph name (`User::META.morph`, `user` by default) and
/// `subscribable_id` its integer key. `public_key` is the browser's `p256dh` key and `auth_token`
/// its `auth` secret.
///
/// The model's own `query()` reads `push_subscriptions` on the default connection. The package's
/// helpers ([`HasPushSubscriptions`](crate::HasPushSubscriptions), [`find_by_endpoint`](Self::find_by_endpoint)
/// and the channel) use `WEBPUSH_DB_TABLE` and `WEBPUSH_DB_CONNECTION`, so prefer them when you
/// change either. For a custom query, start from [`WebPushConfig::table`].
#[model(table = "push_subscriptions")]
pub struct PushSubscription {
    /// The key.
    pub id: i64,
    /// The morph name of the owner.
    pub subscribable_type: String,
    /// The key of the owner.
    pub subscribable_id: i64,
    /// The push service URL, unique.
    pub endpoint: String,
    /// The browser's `p256dh` key, base64url.
    pub public_key: Option<String>,
    /// The browser's `auth` secret, base64url.
    pub auth_token: Option<String>,
    /// `aes128gcm` or `aesgcm`; `None` means `aes128gcm`.
    pub content_encoding: Option<String>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When the row was last updated.
    pub updated_at: Option<Timestamp>,
}

impl PushSubscription {
    /// The length of the `endpoint` column, as in the migration.
    pub const ENDPOINT_MAX_LENGTH: u32 = 1024;

    /// The subscription the client sends to.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Subscription`] or [`crate::Error::UnsupportedContentEncoding`] when the
    /// stored values are unusable.
    pub fn subscription(&self) -> crate::Result<Subscription> {
        Subscription::from_parts(
            self.endpoint.clone(),
            self.public_key.as_deref(),
            self.auth_token.as_deref(),
            self.content_encoding.as_deref(),
        )
    }

    /// Find a subscription by its endpoint in the configured table (`findByEndpoint`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn find_by_endpoint(endpoint: &str) -> ::laravel::Result<Option<Self>> {
        WebPushConfig::current()
            .table()
            .filter(col("endpoint").eq(endpoint.to_owned()))
            .first::<Self>()
            .await
    }
}
