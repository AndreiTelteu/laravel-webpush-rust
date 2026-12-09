use ::laravel::db::col;
use ::laravel::notification;
use serde::{Deserialize, Serialize};

use crate::client::{SendReport, WebPushClient};
use crate::error::Error;
use crate::integration::config::WebPushConfig;
use crate::integration::models::PushSubscription;
use crate::message::PushMessage;
use crate::subscription::Subscription;

/// Where a notifiable receives the `webpush` channel.
///
/// Laravel Rust passes a channel only the route and the message, so the route names the owner and
/// the channel loads the stored subscriptions when it sends, which also keeps queued notifications
/// current. A fixed list of subscriptions works too, for on-demand notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WebPushRoute {
    /// The subscriptions stored for one model, see
    /// [`HasPushSubscriptions::push_route`](crate::HasPushSubscriptions::push_route).
    Subscribable {
        /// The morph name of the owner.
        subscribable_type: String,
        /// The key of the owner.
        subscribable_id: i64,
    },
    /// These subscriptions, not stored anywhere. Expired ones cannot be deleted by the channel;
    /// listen for [`WebPushNotificationFailed`] to forget them.
    Subscriptions {
        /// The subscriptions.
        subscriptions: Vec<Subscription>,
    },
}

impl WebPushRoute {
    /// A route to a fixed list of subscriptions.
    #[must_use]
    pub fn subscriptions(subscriptions: impl IntoIterator<Item = Subscription>) -> Self {
        Self::Subscriptions {
            subscriptions: subscriptions.into_iter().collect(),
        }
    }
}

/// Dispatched for every subscription the push service accepted (the PHP `NotificationSent`).
#[derive(Debug)]
pub struct WebPushNotificationSent {
    /// The push service's answer.
    pub report: SendReport,
    /// The subscription the message went to.
    pub subscription: Subscription,
    /// The stored row, when the route named an owner.
    pub record: Option<PushSubscription>,
    /// The message.
    pub message: PushMessage,
}

/// Dispatched for every subscription the message did not reach (the PHP `NotificationFailed`).
///
/// The channel still finishes successfully, as in PHP, so one dead subscription never fails a
/// notification that reached other browsers. A stored subscription the push service reported
/// expired (`404` or `410`) is deleted before the event is dispatched, and `deleted` is `true`.
#[derive(Debug)]
pub struct WebPushNotificationFailed {
    /// The endpoint of the subscription.
    pub endpoint: String,
    /// The push service's answer, or `None` when the request could not be built.
    pub report: Option<SendReport>,
    /// Why the request could not be built: an unusable stored key, for example.
    pub error: Option<Error>,
    /// The subscription, when its stored values were usable.
    pub subscription: Option<Subscription>,
    /// The stored row, when the route named an owner.
    pub record: Option<PushSubscription>,
    /// The message.
    pub message: PushMessage,
    /// Whether the channel deleted the expired stored subscription.
    pub deleted: bool,
}

/// Remembers the first listener error so the remaining subscriptions are still handled.
fn keep_first_error(first: &mut Option<::laravel::Error>, result: ::laravel::Result<()>) {
    if let Err(error) = result {
        first.get_or_insert(error);
    }
}

/// The `webpush` notification channel (the PHP `WebPushChannel`).
///
/// A notification builds a [`WebPushMessage`](crate::WebPushMessage) or a
/// [`DeclarativeWebPushMessage`](crate::DeclarativeWebPushMessage) with `#[via(WebPush)]`, and the
/// notifiable implements `Receives<WebPush>` to return its [`WebPushRoute`]. The message is
/// encrypted and sent to every subscription, concurrently; each result dispatches a
/// [`WebPushNotificationSent`] or [`WebPushNotificationFailed`] event.
#[derive(Debug, Clone, Copy)]
pub struct WebPush;

#[notification::channel(name = "webpush")]
impl WebPush {
    async fn send(route: WebPushRoute, message: PushMessage) -> ::laravel::Result<()> {
        let config = WebPushConfig::current();
        let targets = match route {
            WebPushRoute::Subscribable {
                subscribable_type,
                subscribable_id,
            } => config
                .table()
                .filter(col("subscribable_type").eq(subscribable_type) & col("subscribable_id").eq(subscribable_id))
                .order_by("id")
                .get::<PushSubscription>()
                .await?
                .into_iter()
                .map(|record| (record.subscription(), Some(record)))
                .collect(),
            WebPushRoute::Subscriptions { subscriptions } => subscriptions
                .into_iter()
                .map(|subscription| (Ok(subscription), None))
                .collect::<Vec<_>>(),
        };

        if targets.is_empty() {
            return Ok(());
        }

        let payload = message.payload()?;
        let client = ::laravel::resolve::<WebPushClient>().await?;
        let (usable, unusable): (Vec<_>, Vec<_>) =
            targets.into_iter().partition(|(subscription, _)| subscription.is_ok());
        let (subscriptions, records): (Vec<Subscription>, Vec<Option<PushSubscription>>) = usable
            .into_iter()
            .filter_map(|(subscription, record)| subscription.ok().map(|subscription| (subscription, record)))
            .unzip();
        let results = client.send_many(&subscriptions, &payload, message.options()).await;

        // A failing listener must not stop the loop: later expired rows still need deleting.
        let mut failure = None;

        for ((subscription, record), result) in subscriptions.into_iter().zip(records).zip(results) {
            match result {
                Ok(report) if report.is_success() => {
                    let dispatched = ::laravel::event::dispatch(WebPushNotificationSent {
                        report,
                        subscription,
                        record,
                        message: message.clone(),
                    })
                    .await;

                    keep_first_error(&mut failure, dispatched);
                }
                Ok(report) => {
                    let deleted = match &record {
                        Some(record) if report.is_expired() => {
                            config.table().filter(col("id").eq(record.id)).delete().await? > 0
                        }
                        _ => false,
                    };

                    let dispatched = ::laravel::event::dispatch(WebPushNotificationFailed {
                        endpoint: subscription.endpoint().to_owned(),
                        report: Some(report),
                        error: None,
                        subscription: Some(subscription),
                        record,
                        message: message.clone(),
                        deleted,
                    })
                    .await;

                    keep_first_error(&mut failure, dispatched);
                }
                Err(error) => {
                    let dispatched = ::laravel::event::dispatch(WebPushNotificationFailed {
                        endpoint: subscription.endpoint().to_owned(),
                        report: None,
                        error: Some(error),
                        subscription: Some(subscription),
                        record,
                        message: message.clone(),
                        deleted: false,
                    })
                    .await;

                    keep_first_error(&mut failure, dispatched);
                }
            }
        }

        for (subscription, record) in unusable {
            if let (Err(error), Some(record)) = (subscription, record) {
                let dispatched = ::laravel::event::dispatch(WebPushNotificationFailed {
                    endpoint: record.endpoint.clone(),
                    report: None,
                    error: Some(error),
                    subscription: None,
                    record: Some(record),
                    message: message.clone(),
                    deleted: false,
                })
                .await;

                keep_first_error(&mut failure, dispatched);
            }
        }

        failure.map_or(Ok(()), Err)
    }

    fn check(message: &PushMessage) -> ::laravel::Result<()> {
        let checked = message
            .payload()
            .and_then(|payload| {
                if payload.len() > crate::MAX_PAYLOAD_LENGTH {
                    Err(Error::PayloadTooLarge {
                        size: payload.len(),
                        max: crate::MAX_PAYLOAD_LENGTH,
                    })
                } else {
                    Ok(())
                }
            })
            .and_then(|()| message.options().validate());

        checked.map_err(|error| ::laravel::abort_with(500, error.to_string()))
    }
}
