//! The Laravel Rust integration against the framework's in-memory SQLite: config section, migration,
//! `HasPushSubscriptions`, the `webpush` channel end to end against a mock push service, events and
//! `webpush:vapid`.
#![cfg(feature = "laravel")]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Browser, endpoint};
use laravel::config::database::ConnectionConfig;
use laravel::db;
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::model::model;
use laravel::notification;
use laravel::notification::Receives;
use laravel::testing::prelude::*;
use laravel_webpush::{
    DeclarativeWebPushMessage, HasPushSubscriptions, Padding, PushMessage, PushSubscription, Subscription, Urgency,
    VapidKeys, WebPush, WebPushClient, WebPushConfig, WebPushMessage, WebPushNotificationFailed,
    WebPushNotificationSent, WebPushRoute, WebPushServiceProvider,
};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---- models and notifications -------------------------------------------------------------------------------

#[model]
pub struct User {
    pub id: i64,
    pub name: String,
}

impl HasPushSubscriptions for User {}

impl Receives<WebPush> for User {
    fn route(&self) -> Option<WebPushRoute> {
        self.push_route()
    }
}

/// An on-demand notifiable with a fixed list of subscriptions.
struct Guest(Vec<Subscription>);

impl Receives<WebPush> for Guest {
    fn route(&self) -> Option<WebPushRoute> {
        (!self.0.is_empty()).then(|| WebPushRoute::subscriptions(self.0.clone()))
    }
}

struct AccountApproved;

#[notification]
impl AccountApproved {
    #[via(WebPush)]
    fn webpush(&self, _user: &User) -> WebPushMessage {
        WebPushMessage::create()
            .title("Approved!")
            .icon("/approved-icon.png")
            .body("Your account was approved!")
            .action("View account", "view_account")
            .ttl(1000)
    }
}

#[notification]
impl AccountApproved {
    #[via(WebPush)]
    fn webpush(&self, _guest: &Guest) -> DeclarativeWebPushMessage {
        DeclarativeWebPushMessage::create()
            .title("Approved!")
            .navigate("https://myapp.com")
            .urgency(Urgency::High)
    }
}

struct Broken;

#[notification]
impl Broken {
    #[via(WebPush)]
    fn webpush(&self, _user: &User) -> DeclarativeWebPushMessage {
        DeclarativeWebPushMessage::create().title("No navigate URL")
    }
}

// ---- setup --------------------------------------------------------------------------------------------------

fn keys() -> VapidKeys {
    common::generated_keys()
}

fn configure() -> ApplicationBuilder {
    configure_in(env!("CARGO_MANIFEST_DIR"))
}

fn configure_in(base_path: impl Into<PathBuf>) -> ApplicationBuilder {
    let keys = keys();

    Application::configure()
        .for_testing(base_path.into())
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider);
        })
        .with_envs([
            ("VAPID_PUBLIC_KEY", keys.public_key()),
            ("VAPID_PRIVATE_KEY", keys.private_key()),
            ("VAPID_SUBJECT", "mailto:ops@example.com".to_owned()),
        ])
        .with_config(|config, _| {
            let mut connection = ConnectionConfig::new("sqlite::memory:");
            connection.max_connections = 1;
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
        })
}

async fn create_users() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
        })
        .await
}

async fn boot(builder: ApplicationBuilder) -> Application {
    let app = builder.create();

    app.command("migrate").await.assert_successful();
    app.scope(async || create_users().await).await.unwrap();

    app
}

async fn app() -> Application {
    boot(configure()).await
}

async fn user(name: &str) -> laravel::Result<User> {
    let id = db::table("users")
        .insert_get_id(db::values! { name: name.to_owned() }, "id")
        .await?;

    Ok(User {
        id,
        name: name.to_owned(),
        ..User::query().find_or_fail(id).await?
    })
}

async fn mount(server: &MockServer, name: &str, status: u16) {
    Mock::given(method("POST"))
        .and(path(format!("/push/{name}")))
        .respond_with(ResponseTemplate::new(status))
        .mount(server)
        .await;
}

async fn bodies(server: &MockServer, name: &str) -> Vec<Vec<u8>> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| request.url.path() == format!("/push/{name}"))
        .map(|request| request.body)
        .collect()
}

// ---- config, provider and migration -------------------------------------------------------------------------

#[laravel::test]
async fn the_config_section_reads_the_environment_with_php_defaults() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider);
        })
        .with_env("APP_URL", "https://example.com")
        .create();
    let section = app.config().section::<WebPushConfig>().clone();

    assert_eq!(section.table, "push_subscriptions");
    assert_eq!(section.connection, None);
    assert_eq!(section.automatic_padding, Padding::Automatic);
    assert_eq!(section.ttl, 2_419_200);
    assert_eq!(section.urgency, None);
    assert_eq!(section.max_concurrency, 20);

    let settings = section
        .client_config("https://example.com", std::path::Path::new("."))
        .unwrap();

    assert!(settings.vapid.is_none(), "no keys, no VAPID");

    let app = configure()
        .with_envs([
            ("WEBPUSH_DB_TABLE", "browser_subscriptions"),
            ("WEBPUSH_DB_CONNECTION", "push"),
            ("WEBPUSH_AUTOMATIC_PADDING", "false"),
            ("WEBPUSH_TTL", "3600"),
            ("WEBPUSH_URGENCY", "high"),
            ("WEBPUSH_TIMEOUT", "5"),
            ("WEBPUSH_MAX_CONCURRENCY", "4"),
            ("VAPID_SUBJECT", ""),
            ("APP_URL", "https://app.example"),
        ])
        .create();
    let config = app.config();
    let section = config.section::<WebPushConfig>().clone();
    let settings = section.client_config(&config.app.url, &config.app.base_path).unwrap();

    assert_eq!(section.table, "browser_subscriptions");
    assert_eq!(section.connection.as_deref(), Some("push"));
    assert_eq!(settings.padding, Padding::None);
    assert_eq!(settings.ttl, 3600);
    assert_eq!(settings.urgency, Some(Urgency::High));
    assert_eq!(settings.timeout.as_secs(), 5);
    assert_eq!(settings.max_concurrency, 4);
    assert_eq!(
        settings.vapid.as_ref().map(|vapid| vapid.subject()),
        Some("https://app.example"),
        "APP_URL is the default subject"
    );
    assert!(!format!("{section:?}").contains(section.private_key.as_deref().unwrap()));
}

#[laravel::test]
async fn the_connect_timeout_is_read_from_the_environment() {
    let defaults = configure().create();
    let config = defaults.config();
    let settings = config
        .section::<WebPushConfig>()
        .client_config(&config.app.url, &config.app.base_path)
        .unwrap();

    assert_eq!(settings.connect_timeout.as_secs(), 10);

    let app = configure().with_env("WEBPUSH_CONNECT_TIMEOUT", "3").create();
    let config = app.config();
    let settings = config
        .section::<WebPushConfig>()
        .client_config(&config.app.url, &config.app.base_path)
        .unwrap();

    assert_eq!(settings.connect_timeout.as_secs(), 3);
    assert_eq!(settings.timeout.as_secs(), 30, "the request timeout is independent");
}

#[laravel::test]
async fn a_pem_file_wins_and_is_resolved_against_the_application_root() {
    let (public, private) = common::rfc_pair();
    let dir = temp_dir();

    std::fs::create_dir_all(dir.join("storage")).unwrap();
    std::fs::write(
        dir.join("storage/vapid.pem"),
        common::pem("EC PRIVATE KEY", &common::sec1_der(&private, Some(&public), true)),
    )
    .unwrap();

    let app = configure_in(&dir)
        .with_env("VAPID_PEM_FILE", "storage/vapid.pem")
        .create();
    let config = app.config();
    let settings = config
        .section::<WebPushConfig>()
        .client_config(&config.app.url, &config.app.base_path)
        .unwrap();

    assert_eq!(
        settings.vapid.map(|vapid| vapid.keys().public_key()).as_deref(),
        Some(common::RFC_PUBLIC)
    );

    std::fs::remove_dir_all(dir).unwrap();
}

#[laravel::test]
async fn the_client_is_a_singleton_and_bad_keys_fail_only_when_it_is_used() {
    let app = configure().create();
    let first: std::sync::Arc<WebPushClient> = app.resolve::<WebPushClient>().await.into();
    let second: std::sync::Arc<WebPushClient> = app.resolve::<WebPushClient>().await.into();

    assert!(std::sync::Arc::ptr_eq(&first, &second));
    assert!(first.config().vapid.is_some());

    let broken = configure().with_env("VAPID_PRIVATE_KEY", "AAAA").create();
    let result = broken
        .scope(async || laravel::resolve::<WebPushClient>().await.map(drop))
        .await;

    let error = result.expect_err("the keys are refused").to_string();

    assert!(error.contains("32 bytes"), "{error}");
}

#[laravel::test]
async fn the_migration_creates_the_php_table() {
    let app = app().await;

    app.scope(async || -> laravel::Result<()> {
        db::table("push_subscriptions")
            .insert(db::values! {
                subscribable_type: "user",
                subscribable_id: 1,
                endpoint: "https://push.example.net/1",
                public_key: None::<String>,
                auth_token: None::<String>,
                content_encoding: None::<String>,
                created_at: laravel::now().timestamp(),
                updated_at: laravel::now().timestamp(),
            })
            .await?;

        let duplicate = db::table("push_subscriptions")
            .insert(db::values! {
                subscribable_type: "user",
                subscribable_id: 2,
                endpoint: "https://push.example.net/1",
            })
            .await;

        assert!(duplicate.is_err(), "the endpoint is unique");

        let rows: Vec<PushSubscription> = db::table("push_subscriptions").get().await?;

        assert_eq!(rows.len(), 1);
        assert!(
            rows[0]
                .subscription()
                .is_ok_and(|subscription| !subscription.has_keys())
        );

        Ok(())
    })
    .await
    .unwrap();
}

#[laravel::test]
async fn a_custom_table_name_is_used_by_the_migration_and_the_helpers() {
    let app = boot(configure().with_env("WEBPUSH_DB_TABLE", "browser_subscriptions")).await;
    let browser = Browser::new();

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;

        taylor
            .update_push_subscription(
                "https://push.example.net/t",
                Some(&browser.p256dh()),
                Some(&browser.auth_secret()),
                None,
            )
            .await?;

        assert_eq!(db::table("browser_subscriptions").count().await?, 1);
        assert_eq!(taylor.push_subscriptions().await?.len(), 1);

        Ok(())
    })
    .await
    .unwrap();
}

#[laravel::test]
async fn the_configured_table_is_public_and_the_endpoint_length_matches_the_migration() {
    let app = boot(configure().with_env("WEBPUSH_DB_TABLE", "browser_subscriptions")).await;
    let browser = Browser::new();

    assert_eq!(PushSubscription::ENDPOINT_MAX_LENGTH, 1024);

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;

        taylor
            .update_push_subscription(
                "https://push.example.net/t",
                Some(&browser.p256dh()),
                Some(&browser.auth_secret()),
                None,
            )
            .await?;

        let rows = WebPushConfig::current().table().get::<PushSubscription>().await?;

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].endpoint, "https://push.example.net/t");

        Ok(())
    })
    .await
    .unwrap();
}

// ---- HasPushSubscriptions -----------------------------------------------------------------------------------

#[laravel::test]
async fn subscriptions_are_created_updated_moved_and_deleted_like_php() {
    let app = app().await;
    let first = Browser::new();
    let second = Browser::new();

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;
        let abigail = user("Abigail").await?;
        let endpoint = "https://fcm.googleapis.com/fcm/send/abc";

        let created = taylor
            .update_push_subscription(
                endpoint,
                Some(&first.p256dh()),
                Some(&first.auth_secret()),
                Some("aes128gcm"),
            )
            .await?;

        assert_eq!(created.subscribable_type, "user");
        assert_eq!(created.subscribable_id, taylor.id);
        assert_eq!(created.public_key.as_deref(), Some(first.p256dh().as_str()));
        assert_eq!(created.content_encoding.as_deref(), Some("aes128gcm"));
        assert!(created.created_at.is_some() && created.updated_at.is_some());
        assert!(taylor.owns_push_subscription(&created));
        assert!(!abigail.owns_push_subscription(&created));

        // The same owner: the keys are updated in place.
        let updated = taylor
            .update_push_subscription(endpoint, Some(&second.p256dh()), Some(&second.auth_secret()), None)
            .await?;

        assert_eq!(updated.id, created.id);
        assert_eq!(updated.public_key.as_deref(), Some(second.p256dh().as_str()));
        assert_eq!(updated.content_encoding, None);

        // Another owner: the subscription moves.
        let moved = abigail
            .update_push_subscription(endpoint, Some(&second.p256dh()), Some(&second.auth_secret()), None)
            .await?;

        assert_ne!(moved.id, created.id);
        assert!(abigail.owns_push_subscription(&moved));
        assert!(taylor.push_subscriptions().await?.is_empty());
        assert_eq!(abigail.push_subscriptions().await?.len(), 1);
        assert_eq!(
            PushSubscription::find_by_endpoint(endpoint).await?.map(|row| row.id),
            Some(moved.id)
        );

        // Deleting is scoped to the owner.
        assert_eq!(taylor.delete_push_subscription(endpoint).await?, 0);
        assert_eq!(abigail.delete_push_subscription(endpoint).await?, 1);
        assert!(PushSubscription::find_by_endpoint(endpoint).await?.is_none());

        Ok(())
    })
    .await
    .unwrap();
}

#[laravel::test]
async fn invalid_subscriptions_are_refused_before_they_are_stored() {
    let app = app().await;
    let browser = Browser::new();

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;

        for (endpoint, key, token, encoding) in [
            ("not a url", Some(browser.p256dh()), Some(browser.auth_secret()), None),
            (
                "https://push.example.net/1",
                Some("AAAA".to_owned()),
                Some(browser.auth_secret()),
                None,
            ),
            ("https://push.example.net/1", Some(browser.p256dh()), None, None),
            (
                "https://push.example.net/1",
                Some(browser.p256dh()),
                Some(browser.auth_secret()),
                Some("gzip"),
            ),
        ] {
            let result = taylor
                .update_push_subscription(endpoint, key.as_deref(), token.as_deref(), encoding)
                .await;

            assert!(result.is_err(), "{endpoint} {encoding:?}");
        }

        assert!(taylor.push_subscriptions().await?.is_empty());

        Ok(())
    })
    .await
    .unwrap();
}

// ---- the channel --------------------------------------------------------------------------------------------

#[laravel::test]
async fn the_channel_sends_to_every_subscription_deletes_expired_ones_and_dispatches_events() {
    let server = MockServer::start().await;

    mount(&server, "alive", 201).await;
    mount(&server, "gone", 410).await;
    mount(&server, "busy", 429).await;

    let app = app().await;
    let mut alive = Browser::new();
    let gone = Browser::new();
    let busy = Browser::new();

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;

        for (name, browser) in [("alive", &alive), ("gone", &gone), ("busy", &busy)] {
            taylor
                .update_push_subscription(
                    &endpoint(&server, name),
                    Some(&browser.p256dh()),
                    Some(&browser.auth_secret()),
                    None,
                )
                .await?;
        }

        let events = event::fake();

        notification::to(&taylor).send(AccountApproved).await?;

        let sent = events.dispatched::<WebPushNotificationSent>();
        let failed = events.dispatched::<WebPushNotificationFailed>();

        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].report.endpoint(), endpoint(&server, "alive"));
        assert!(
            sent[0]
                .record
                .as_ref()
                .is_some_and(|record| record.subscribable_id == taylor.id)
        );
        assert_eq!(failed.len(), 2);

        let expired = failed
            .iter()
            .find(|event| event.endpoint == endpoint(&server, "gone"))
            .expect("a failure for the expired subscription");

        assert!(expired.deleted);
        assert!(expired.report.as_ref().is_some_and(|report| report.is_expired()));

        let throttled = failed
            .iter()
            .find(|event| event.endpoint == endpoint(&server, "busy"))
            .expect("a failure for the throttled subscription");

        assert!(!throttled.deleted);
        assert_eq!(throttled.report.as_ref().and_then(|report| report.status()), Some(429));

        let remaining: Vec<String> = taylor
            .push_subscriptions()
            .await?
            .into_iter()
            .map(|row| row.endpoint)
            .collect();

        assert_eq!(remaining, [endpoint(&server, "alive"), endpoint(&server, "busy")]);

        Ok(())
    })
    .await
    .unwrap();

    let body = bodies(&server, "alive").await.remove(0);
    let (plaintext, padded) = alive.decrypt(&body);
    let payload: Value = serde_json::from_slice(&plaintext).unwrap();

    assert_eq!(padded, 2820);
    assert_eq!(
        payload,
        json!({
            "title": "Approved!",
            "icon": "/approved-icon.png",
            "body": "Your account was approved!",
            "actions": [{ "title": "View account", "action": "view_account" }],
        })
    );

    let request = &server.received_requests().await.unwrap()[0];

    assert_eq!(
        request.headers.get("ttl").and_then(|value| value.to_str().ok()),
        Some("1000")
    );
}

#[laravel::test]
async fn a_notifiable_without_subscriptions_sends_nothing() {
    let server = MockServer::start().await;
    let app = app().await;

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;
        let events = event::fake();

        notification::to(&taylor).send(AccountApproved).await?;
        notification::to(&Guest(Vec::new())).send(AccountApproved).await?;

        assert!(events.dispatched::<WebPushNotificationSent>().is_empty());
        assert!(events.dispatched::<WebPushNotificationFailed>().is_empty());

        Ok(())
    })
    .await
    .unwrap();

    assert!(server.received_requests().await.unwrap_or_default().is_empty());
}

#[laravel::test]
async fn a_fixed_route_sends_a_declarative_message() {
    let server = MockServer::start().await;

    mount(&server, "guest", 201).await;

    let app = app().await;
    let mut browser = Browser::new();
    let guest = Guest(vec![browser.subscription(&endpoint(&server, "guest"))]);

    app.scope(async || notification::to(&guest).send(AccountApproved).await)
        .await
        .unwrap();

    let request = server.received_requests().await.unwrap().remove(0);
    let header = |name: &str| request.headers.get(name).and_then(|value| value.to_str().ok());

    assert_eq!(header("content-type"), Some("application/json"));
    assert_eq!(header("urgency"), Some("high"));
    assert!(header("authorization").is_some_and(|value| value.starts_with("vapid t=")));

    let payload: Value = serde_json::from_slice(&browser.decrypt(&request.body).0).unwrap();

    assert_eq!(
        payload,
        json!({
            "web_push": 8030,
            "notification": { "title": "Approved!", "navigate": "https://myapp.com" },
        })
    );
}

#[laravel::test]
async fn a_failing_listener_does_not_stop_the_remaining_subscriptions() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    let server = MockServer::start().await;

    mount(&server, "first", 410).await;
    mount(&server, "second", 410).await;

    let app = boot(configure().with_events(|events, _| {
        events.listen(
            async |_event: event::Event<WebPushNotificationFailed>| -> laravel::Result<()> {
                match CALLS.fetch_add(1, Ordering::SeqCst) {
                    0 => Err(laravel::abort_with(500, "the listener failed")),
                    _ => Ok(()),
                }
            },
        );
    }))
    .await;
    let first = Browser::new();
    let second = Browser::new();

    let result = app
        .scope(async || -> laravel::Result<()> {
            let taylor = user("Taylor").await?;

            for (name, browser) in [("first", &first), ("second", &second)] {
                taylor
                    .update_push_subscription(
                        &endpoint(&server, name),
                        Some(&browser.p256dh()),
                        Some(&browser.auth_secret()),
                        None,
                    )
                    .await?;
            }

            let sent = notification::to(&taylor).send(AccountApproved).await;

            assert!(
                taylor.push_subscriptions().await?.is_empty(),
                "both expired rows are deleted"
            );

            sent
        })
        .await;

    assert!(result.is_err_and(|error| error.to_string().contains("the listener failed")));
    assert_eq!(CALLS.load(Ordering::SeqCst), 2, "the second event is still dispatched");
}

#[laravel::test]
async fn an_unusable_stored_subscription_dispatches_a_failure_and_the_rest_still_send() {
    let server = MockServer::start().await;

    mount(&server, "alive", 201).await;

    let app = app().await;
    let alive = Browser::new();

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;

        taylor
            .update_push_subscription(
                &endpoint(&server, "alive"),
                Some(&alive.p256dh()),
                Some(&alive.auth_secret()),
                None,
            )
            .await?;
        db::table("push_subscriptions")
            .insert(db::values! {
                subscribable_type: "user",
                subscribable_id: taylor.id,
                endpoint: endpoint(&server, "corrupt"),
                public_key: "not-a-key",
                auth_token: "AAAA",
            })
            .await?;

        let events = event::fake();

        notification::to(&taylor).send(AccountApproved).await?;

        let failed = events.dispatched::<WebPushNotificationFailed>();

        assert_eq!(events.dispatched::<WebPushNotificationSent>().len(), 1);
        assert_eq!(failed.len(), 1);
        assert!(failed[0].report.is_none() && failed[0].subscription.is_none());
        assert!(
            failed[0]
                .error
                .as_ref()
                .is_some_and(|error| error.to_string().contains("p256dh"))
        );
        assert!(failed[0].record.is_some() && !failed[0].deleted);

        Ok(())
    })
    .await
    .unwrap();
}

#[laravel::test]
async fn an_invalid_message_is_refused_before_anything_is_sent() {
    let server = MockServer::start().await;
    let app = app().await;
    let browser = Browser::new();

    let result = app
        .scope(async || -> laravel::Result<()> {
            let taylor = user("Taylor").await?;

            taylor
                .update_push_subscription(
                    &endpoint(&server, "x"),
                    Some(&browser.p256dh()),
                    Some(&browser.auth_secret()),
                    None,
                )
                .await?;

            notification::to(&taylor).send(Broken).await
        })
        .await;

    assert!(result.is_err_and(|error| error.to_string().contains("\"navigate\" must be set")));
    assert!(server.received_requests().await.unwrap_or_default().is_empty());
}

#[laravel::test]
async fn the_notification_fake_exposes_the_message() {
    let app = app().await;

    app.scope(async || -> laravel::Result<()> {
        let taylor = user("Taylor").await?;
        let fake = notification::fake();

        notification::to(&taylor).send(AccountApproved).await?;

        fake.assert_sent_to_where::<AccountApproved>(&taylor, |sent| {
            sent.message::<WebPush>()
                .and_then(PushMessage::as_generic)
                .is_some_and(|message| message.title.as_deref() == Some("Approved!"))
        });

        Ok(())
    })
    .await
    .unwrap();
}

// ---- webpush:vapid ------------------------------------------------------------------------------------------

fn temp_dir() -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    let dir = std::env::temp_dir().join(format!(
        "laravel-webpush-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));

    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn env_value(contents: &str, key: &str) -> Option<String> {
    contents
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")).map(str::to_owned))
}

fn bare_app(dir: &PathBuf) -> Application {
    Application::configure()
        .for_testing(dir)
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider);
        })
        .create()
}

#[laravel::test]
async fn the_vapid_command_shows_keys_without_writing() {
    let dir = temp_dir();
    let result = bare_app(&dir).command("webpush:vapid --show").await;

    result.assert_successful().assert_output_contains("VAPID_PUBLIC_KEY=");
    result.assert_output_contains("VAPID_PRIVATE_KEY=");

    assert!(!dir.join(".env").exists());

    std::fs::remove_dir_all(dir).unwrap();
}

#[laravel::test]
async fn the_vapid_command_writes_new_keys_into_env() {
    let dir = temp_dir();

    std::fs::write(
        dir.join(".env"),
        "APP_NAME=Demo\nVAPID_PUBLIC_KEY=\nVAPID_PRIVATE_KEY=\n",
    )
    .unwrap();

    bare_app(&dir)
        .command("webpush:vapid")
        .await
        .assert_successful()
        .assert_error_output_contains("VAPID keys set successfully.");

    let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
    let public = env_value(&contents, "VAPID_PUBLIC_KEY").unwrap();
    let private = env_value(&contents, "VAPID_PRIVATE_KEY").unwrap();

    assert!(contents.starts_with("APP_NAME=Demo\n"));
    assert_eq!(contents.matches("VAPID_PUBLIC_KEY=").count(), 1);
    assert!(
        VapidKeys::from_base64(&public, &private).is_ok(),
        "the written keys load back"
    );

    std::fs::remove_dir_all(dir).unwrap();
}

#[laravel::test]
async fn existing_keys_are_kept_unless_confirmed_or_forced() {
    let dir = temp_dir();
    let old = keys();
    let original = format!(
        "VAPID_PUBLIC_KEY={}\nVAPID_PRIVATE_KEY={}\n",
        old.public_key(),
        old.private_key()
    );

    std::fs::write(dir.join(".env"), &original).unwrap();

    // Without a terminal the confirmation takes its default, no.
    bare_app(&dir)
        .command("webpush:vapid")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("--force");

    assert_eq!(std::fs::read_to_string(dir.join(".env")).unwrap(), original);

    bare_app(&dir)
        .command("webpush:vapid")
        .expects_confirmation(
            "VAPID keys are already set. Replace them? Existing push subscriptions will stop working.",
            true,
        )
        .await
        .assert_successful();

    let confirmed = std::fs::read_to_string(dir.join(".env")).unwrap();

    assert_ne!(env_value(&confirmed, "VAPID_PUBLIC_KEY"), Some(old.public_key()));

    bare_app(&dir)
        .command("webpush:vapid --force")
        .await
        .assert_successful();

    let forced = std::fs::read_to_string(dir.join(".env")).unwrap();

    assert_ne!(forced, confirmed);

    std::fs::remove_dir_all(dir).unwrap();
}
