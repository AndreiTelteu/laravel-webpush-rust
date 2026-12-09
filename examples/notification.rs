//! Sends a push notification through the `webpush` channel to one browser subscription.
//!
//! ```shell
//! VAPID_PUBLIC_KEY=... VAPID_PRIVATE_KEY=... VAPID_SUBJECT=mailto:you@example.com \
//! WEBPUSH_SUBSCRIPTION='{"endpoint":"https://...","keys":{"p256dh":"...","auth":"..."}}' \
//! cargo run --example notification
//! ```
//!
//! `WEBPUSH_SUBSCRIPTION` is the JSON of `PushSubscription.toJSON()` from the browser. In a real
//! application the provider is registered in `src/app.rs`, the `User` model implements
//! `HasPushSubscriptions` and notifications are sent from handlers or jobs; this example boots a
//! minimal application and sends one directly.

use laravel::Application;
use laravel::notification;
use laravel::notification::Receives;
use laravel_webpush::{Subscription, WebPush, WebPushMessage, WebPushRoute, WebPushServiceProvider};
use serde_json::json;

/// An on-demand notifiable with one subscription. Models use `self.push_route()` instead.
struct Browser {
    subscription: Subscription,
}

impl Receives<WebPush> for Browser {
    fn route(&self) -> Option<WebPushRoute> {
        Some(WebPushRoute::subscriptions([self.subscription.clone()]))
    }
}

struct AccountApproved;

#[notification]
impl AccountApproved {
    #[via(WebPush)]
    fn webpush(&self, _browser: &Browser) -> WebPushMessage {
        WebPushMessage::create()
            .title("Approved!")
            .icon("/approved-icon.png")
            .body("Your account was approved!")
            .action("View account", "view_account")
            .data(json!({ "url": "/account" }))
            .ttl(3600)
    }
}

#[tokio::main]
async fn main() -> laravel::Result<()> {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider);
        })
        .create();

    let json = std::env::var("WEBPUSH_SUBSCRIPTION").unwrap_or_default();
    let browser = Browser {
        subscription: Subscription::from_json(&json)?,
    };

    app.scope(async || notification::to(&browser).send(AccountApproved).await)
        .await?;

    println!("Notification sent.");

    Ok(())
}
