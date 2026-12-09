use std::future::Future;

use ::laravel::db::{Builder, col};
use ::laravel::model::Model;

use crate::integration::channel::WebPushRoute;
use crate::integration::config::WebPushConfig;
use crate::integration::models::PushSubscription;
use crate::subscription::{ContentEncoding, Subscription};

/// A notifiable model that stores browser push subscriptions (the PHP `HasPushSubscriptions`
/// trait).
///
/// Every method has a default; implement it with `impl HasPushSubscriptions for User {}`. The
/// owner is stored as the model's morph name and integer key, so the model needs an integer key.
/// Then route the `webpush` channel to the stored subscriptions:
///
/// ```ignore
/// impl HasPushSubscriptions for User {}
///
/// impl Receives<WebPush> for User {
///     fn route(&self) -> Option<WebPushRoute> {
///         self.push_route()
///     }
/// }
/// ```
pub trait HasPushSubscriptions: Model + Sync {
    /// The owner columns of this model: its morph name and integer key. `None` when the key is not
    /// an integer.
    #[must_use]
    fn push_subscription_owner(&self) -> Option<(String, i64)> {
        let key = Self::META.key.get(self).to_string().parse().ok()?;

        Some((Self::META.morph.to_owned(), key))
    }

    /// The route of the `webpush` channel: this model's stored subscriptions, loaded when the
    /// notification is sent (`routeNotificationForWebPush`).
    #[must_use]
    fn push_route(&self) -> Option<WebPushRoute> {
        self.push_subscription_owner()
            .map(|(subscribable_type, subscribable_id)| WebPushRoute::Subscribable {
                subscribable_type,
                subscribable_id,
            })
    }

    /// A query on this model's subscriptions in the configured table (`pushSubscriptions()`).
    ///
    /// # Errors
    ///
    /// When the model's key is not an integer.
    fn push_subscriptions_query(&self) -> ::laravel::Result<Builder> {
        let (subscribable_type, subscribable_id) = owner(self)?;

        Ok(WebPushConfig::current()
            .table()
            .filter(col("subscribable_type").eq(subscribable_type) & col("subscribable_id").eq(subscribable_id)))
    }

    /// This model's subscriptions, oldest first (`$user->pushSubscriptions`).
    fn push_subscriptions(&self) -> impl Future<Output = ::laravel::Result<Vec<PushSubscription>>> + Send {
        let query = self.push_subscriptions_query();

        async move { query?.order_by("id").get::<PushSubscription>().await }
    }

    /// Store or update the subscription with this endpoint (`updatePushSubscription`). `key` is
    /// the browser's `p256dh`, `token` its `auth` secret.
    ///
    /// An endpoint this model already owns gets the new keys. An endpoint another model owns is
    /// deleted there and created for this model, as in PHP. The values are checked first, so an
    /// invalid endpoint, key or content encoding is refused instead of stored.
    fn update_push_subscription(
        &self,
        endpoint: &str,
        key: Option<&str>,
        token: Option<&str>,
        content_encoding: Option<&str>,
    ) -> impl Future<Output = ::laravel::Result<PushSubscription>> + Send {
        let checked = owner(self).and_then(|owner| {
            Subscription::from_parts(endpoint, key, token, content_encoding)?;

            let content_encoding = content_encoding
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| ContentEncoding::parse(value).map(|encoding| encoding.as_str().to_owned()))
                .transpose()?;

            Ok((owner, content_encoding))
        });
        let endpoint = endpoint.trim().to_owned();
        let key = key.map(str::to_owned);
        let token = token.map(str::to_owned);

        async move {
            let ((subscribable_type, subscribable_id), content_encoding) = checked?;
            let config = WebPushConfig::current();
            let now = ::laravel::now().timestamp();
            let existing = config
                .table()
                .filter(col("endpoint").eq(endpoint.clone()))
                .first::<PushSubscription>()
                .await?;

            if let Some(existing) = existing {
                if existing.subscribable_type == subscribable_type && existing.subscribable_id == subscribable_id {
                    config
                        .table()
                        .filter(col("id").eq(existing.id))
                        .update(::laravel::db::values! {
                            public_key: key,
                            auth_token: token,
                            content_encoding: content_encoding,
                            updated_at: now,
                        })
                        .await?;

                    return find(&config, existing.id).await;
                }

                config.table().filter(col("id").eq(existing.id)).delete().await?;
            }

            let id = config
                .table()
                .insert_get_id(
                    ::laravel::db::values! {
                        subscribable_type: subscribable_type,
                        subscribable_id: subscribable_id,
                        endpoint: endpoint,
                        public_key: key,
                        auth_token: token,
                        content_encoding: content_encoding,
                        created_at: now,
                        updated_at: now,
                    },
                    "id",
                )
                .await?;

            find(&config, id).await
        }
    }

    /// Delete this model's subscription with this endpoint (`deletePushSubscription`), and return
    /// how many rows were deleted.
    fn delete_push_subscription(&self, endpoint: &str) -> impl Future<Output = ::laravel::Result<u64>> + Send {
        let query = self.push_subscriptions_query();
        let endpoint = endpoint.trim().to_owned();

        async move { query?.filter(col("endpoint").eq(endpoint)).delete().await }
    }

    /// Whether this model owns the subscription (`ownsPushSubscription`).
    #[must_use]
    fn owns_push_subscription(&self, subscription: &PushSubscription) -> bool {
        self.push_subscription_owner()
            .is_some_and(|(subscribable_type, subscribable_id)| {
                subscription.subscribable_type == subscribable_type && subscription.subscribable_id == subscribable_id
            })
    }
}

fn owner<M: HasPushSubscriptions>(model: &M) -> ::laravel::Result<(String, i64)> {
    model.push_subscription_owner().ok_or_else(|| {
        ::laravel::Error::msg(format!(
            "web push subscriptions need an integer key, and the `{}` model's key is not one",
            M::META.name
        ))
    })
}

async fn find(config: &WebPushConfig, id: i64) -> ::laravel::Result<PushSubscription> {
    config
        .table()
        .filter(col("id").eq(id))
        .first::<PushSubscription>()
        .await?
        .ok_or_else(|| ::laravel::Error::msg("the push subscription was not stored"))
}
