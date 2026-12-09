# laravel-webpush

> Part of **OzSuite**, open-source packages for Laravel Rust by Özkan Özcan. A community package, not an official Laravel package. See [all OzSuite packages](https://github.com/ozkanozcan/laravel-rust-packages).

Web Push notifications for [Laravel Rust](https://laravel.com/rust): VAPID authentication, encrypted payloads and
delivery to the push services of Chrome, Edge, Firefox and Safari, with a standalone client you can use without the
framework. It is the Rust counterpart of the PHP package
[`laravel-notification-channels/webpush`](https://github.com/laravel-notification-channels/webpush).

> **Beta notice.** Laravel Rust (`laravel-rust` 0.3.x) is in beta and its API may change before 1.0. All framework code
> in this crate lives in the `integration` module behind the `laravel` feature, so a framework change only touches that
> layer. The core client, keys and message builders do not depend on the framework.

## Installation

```shell
cargo add laravel-webpush
```

Use only the client, without Laravel Rust:

```shell
cargo add laravel-webpush --no-default-features
```

The `laravel` feature ships a migration, so it needs a database backend on `laravel-rust`. SQLite is on by default;
pick PostgreSQL or MySQL with `default-features = false, features = ["laravel", "postgres"]` (or `"mysql"`).

## Register the provider

Laravel Rust has no package auto-discovery. Add the provider in `src/app.rs`:

```rust
use laravel::Application;
use laravel_webpush::WebPushServiceProvider;

Application::configure().with_providers(|providers| {
    providers.add(WebPushServiceProvider);
})
```

The provider registers the `webpush` config section, the `push_subscriptions` migration, a `WebPushClient` singleton
in the container and the `webpush:vapid` command. Then create the table and the keys:

```shell
laravel migrate
laravel webpush:vapid
```

`webpush:vapid` writes `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` into `.env`. **Keep these keys and do not change
them:** every browser subscription is bound to the public key, so new keys make every stored subscription useless.

## Configuration

Settings are read from the environment. Put them in `.env`:

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAPID_PUBLIC_KEY` | none | Public key, unpadded base64url (65 bytes). The browser's `applicationServerKey`. |
| `VAPID_PRIVATE_KEY` | none | Private key, unpadded base64url (32 bytes). |
| `VAPID_PEM_FILE` | none | A PEM file with the key instead (`EC PRIVATE KEY` or `PRIVATE KEY`, P-256), relative to the application root. Wins over the two keys. |
| `VAPID_SUBJECT` | `APP_URL` | A `mailto:` address or an `https:` URL. Safari refuses a missing or invalid subject. |
| `WEBPUSH_DB_TABLE` | `push_subscriptions` | The subscriptions table. |
| `WEBPUSH_DB_CONNECTION` | default connection | The database connection of that table. |
| `WEBPUSH_AUTOMATIC_PADDING` | `true` | `true` pads every payload to 2820 bytes, `false` adds no padding, a number pads to that many bytes (at most 4078). |
| `WEBPUSH_TTL` | `2419200` | Seconds a push service keeps an undelivered message, when the message sets none (four weeks). |
| `WEBPUSH_URGENCY` | none | `very-low`, `low`, `normal` or `high`, when the message sets none. |
| `WEBPUSH_TIMEOUT` | `30` | Request timeout in seconds. |
| `WEBPUSH_CONNECT_TIMEOUT` | `10` | Connect timeout in seconds. |
| `WEBPUSH_MAX_CONCURRENCY` | `20` | Subscriptions sent to at the same time. |
| `WEBPUSH_LOGGING` | `false` | Emit a `tracing` debug event for every request (the push service's origin, never the endpoint path). |

To change one field in code, use `config.section_mut::<WebPushConfig>()` in `with_config`. The private key is redacted
from `Debug` output. Keys are read when the client is first used, so an application without them still boots. Without
keys no `Authorization` header is sent, which most push services refuse.

## In the browser

A page subscribes the browser with your public key and sends the subscription to your application; a service worker
shows the messages. A minimal service worker, `public/sw.js`:

```js
self.addEventListener('push', (event) => {
    const message = event.data ? event.data.json() : {};

    event.waitUntil(self.registration.showNotification(message.title ?? 'Notification', message));
});

self.addEventListener('notificationclick', (event) => {
    event.notification.close();

    const url = event.notification.data?.url;

    if (url) {
        event.waitUntil(clients.openWindow(url));
    }
});
```

`WebPushMessage` sends the options of `showNotification` (`body`, `icon`, `actions`, `data`, ...) next to `title`, so
`showNotification(message.title, message)` shows everything. Subscribing, on a page with your CSRF token in a
`<meta name="csrf-token">` tag:

```js
const VAPID_PUBLIC_KEY = '...'; // the value of VAPID_PUBLIC_KEY

function urlBase64ToUint8Array(base64) {
    const padded = (base64 + '='.repeat((4 - (base64.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/');

    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

async function subscribe() {
    const registration = await navigator.serviceWorker.register('/sw.js');

    if ((await Notification.requestPermission()) !== 'granted') {
        return;
    }

    const subscription = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(VAPID_PUBLIC_KEY),
    });

    await fetch('/push-subscriptions', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
        },
        body: JSON.stringify(subscription.toJSON()),
    });
}
```

Browsers ask for permission only after a user gesture, so call `subscribe()` from a button.

## Saving subscriptions

Implement `HasPushSubscriptions` on the notifiable model (the PHP trait of the same name), and route the `WebPush`
channel to its stored subscriptions:

```rust
use laravel::notification::Receives;
use laravel_webpush::{HasPushSubscriptions, WebPush, WebPushRoute};

impl HasPushSubscriptions for User {}

impl Receives<WebPush> for User {
    fn route(&self) -> Option<WebPushRoute> {
        self.push_route()
    }
}
```

Store what the page posts with `update_push_subscription(endpoint, key, token, content_encoding)`, where `key` is the
browser's `p256dh` and `token` its `auth`:

```rust
use laravel::http::NoContent;
use laravel::prelude::*;

#[laravel::input]
pub struct PushKeys {
    p256dh: String,
    auth: String,
}

#[laravel::input]
pub struct NewPushSubscription {
    endpoint: String,
    keys: PushKeys,
}

pub async fn store(Authenticated(user): Authenticated<User>, request: Request) -> laravel::Result<NoContent> {
    let input: NewPushSubscription = request.json()?;

    user.update_push_subscription(&input.endpoint, Some(&input.keys.p256dh), Some(&input.keys.auth), None)
        .await?;

    Ok(NoContent)
}
```

| Method | PHP equivalent | Effect |
| --- | --- | --- |
| `push_subscriptions().await` | `$user->pushSubscriptions` | The model's subscriptions. `push_subscriptions_query()` is the query. |
| `update_push_subscription(..).await` | `updatePushSubscription` | Create, or update the keys. An endpoint another model owns is moved to this one. |
| `delete_push_subscription(endpoint).await` | `deletePushSubscription` | Delete this model's subscription with that endpoint. |
| `owns_push_subscription(&row)` | `ownsPushSubscription` | Whether the row belongs to this model. |
| `push_route()` | `routeNotificationForWebPush` | The channel route. |

The owner is stored as the model's morph name (`user`) and integer key. Unlike PHP, the endpoint, keys and content
encoding are checked before they are stored, so a malformed subscription is refused instead of failing at send time.
`PushSubscription::find_by_endpoint` and `row.subscription()` (the client's `Subscription`) are available too.

## Sending a notification

Build a `WebPushMessage` with a `#[via(WebPush)]` method:

```rust
use laravel::notification;
use laravel_webpush::{WebPush, WebPushMessage};
use serde_json::json;

pub struct AccountApproved;

#[notification]
impl AccountApproved {
    #[via(WebPush)]
    fn webpush(&self, _user: &User) -> WebPushMessage {
        WebPushMessage::create()
            .title("Approved!")
            .icon("/approved-icon.png")
            .body("Your account was approved!")
            .action("View account", "view_account")
            .data(json!({ "url": "/account" }))
            .ttl(1000)
    }
}

notification::to(&user).queue(AccountApproved).await?;
```

The channel loads the notifiable's subscriptions when it sends, encrypts the message for each one and sends them
concurrently. A complete example is in [`examples/notification.rs`](examples/notification.rs).

### Message reference

| Method | PHP equivalent | Effect |
| --- | --- | --- |
| `WebPushMessage::create()` / `new()` | `new WebPushMessage` | New message. |
| `title`, `body`, `icon`, `badge`, `image`, `dir`, `lang`, `tag` | same | Text fields. |
| `action(title, action)`, `action_with_icon(title, action, icon)` | `action` | Add an action button. |
| `renotify(bool)`, `require_interaction(bool)` | `renotify`, `requireInteraction` | Flags; `false` is left out, as in PHP. |
| `vibrate([..])` | `vibrate` | Vibration pattern. |
| `data(json)` | `data` | Any JSON value. |
| `options(Options)`, `ttl(s)`, `urgency(Urgency)`, `topic(t)` | `options(['TTL' => .., 'urgency' => .., 'topic' => ..])` | Delivery options, not part of the payload. |
| `to_array()` | `toArray` | The payload JSON. |

`to_array()` drops unset and "empty" values (`false`, `""`, `"0"`, `0`, empty lists) exactly as the PHP
`array_filter` does, so a service worker written for the PHP package works unchanged. Messages are
`Serialize + Deserialize`, so queued notifications carry them.

### Declarative Web Push

`DeclarativeWebPushMessage` (the PHP class of the same name) sends a
[declarative push message](https://www.w3.org/TR/push-api/#declarative-push-message) that the browser shows without a
service worker: `{"web_push": 8030, "notification": {..}, "mutable": ..}`. `title` and `navigate` are required; a
message without them fails when the notification is built, before anything is sent.

```rust
#[via(WebPush)]
fn webpush(&self, _user: &User) -> DeclarativeWebPushMessage {
    DeclarativeWebPushMessage::create()
        .title("Approved!")
        .body("Your account was approved!")
        .action("View account", "view_account", "https://myapp.com/accounts")
        .navigate("https://myapp.com")
}
```

It has the generic methods plus `navigate`, `mutable`, `silent` and `timestamp`, and its actions take a `navigate` URL.
Its request content type is `application/json`, as in PHP; replacing the options with `options(..)` drops that
default, as in PHP. Browser support is still limited.

## Results, events and expired subscriptions

For every subscription the channel dispatches `WebPushNotificationSent` or `WebPushNotificationFailed`, the
counterparts of the PHP package's `NotificationSent` and `NotificationFailed`. A stored subscription the push service
reports as gone (`404` or `410`) is deleted first, and the failure event says `deleted: true`. One failing subscription
never fails the notification.

```rust
use laravel::event::{Event, listener};
use laravel_webpush::WebPushNotificationFailed;

#[listener]
async fn log_failed_push(event: Event<WebPushNotificationFailed>) -> laravel::Result<()> {
    if let Some(report) = &event.report {
        tracing::warn!(status = ?report.status(), reason = report.reason(), "web push failed");
    }

    Ok(())
}
```

The events hold the `report` (`SendReport`), the `subscription`, the stored `record` (`PushSubscription`) and the
`message`. The failure event also has `error` for a subscription whose stored keys are unusable, in which case nothing
was sent. Laravel Rust passes only the route and the message to a channel, so the events carry no notifiable.

For on-demand notifications, route to subscriptions that are not stored with
`WebPushRoute::subscriptions([Subscription::from_json(json)?])`. The channel cannot delete those; use the failure event.

## Using the client directly

```rust
use laravel_webpush::{ClientConfig, Options, Subscription, Urgency, Vapid, VapidKeys, WebPushClient, WebPushMessage};

let keys = VapidKeys::from_base64(&public_key, &private_key)?;
let client = WebPushClient::new(ClientConfig::new(Vapid::new(keys, "mailto:ops@example.com")?))?;

let subscription = Subscription::from_json(r#"{"endpoint":"https://...","keys":{"p256dh":"...","auth":"..."}}"#)?;
let message = WebPushMessage::create().title("Hi").body("There");
let payload = serde_json::to_vec(&message.to_array())?;

let report = client.send(&subscription, &payload, &Options::new().urgency(Urgency::High)).await?;

if report.is_expired() {
    // forget the subscription
}

let reports = client.send_many(&[subscription], &payload, &Options::new()).await;
```

With the framework, resolve the configured client with `laravel::resolve::<WebPushClient>().await?` or
`Inject<WebPushClient>`.

- `VapidKeys::generate()`, `from_base64(public, private)` (the format the PHP package and the `web-push` npm tool
  print; base64url or standard base64, padded or not), `from_pem` and `from_pem_file` (SEC1 or PKCS#8, unencrypted,
  with the public point included as OpenSSL writes it). `public_key()` is the browser's `applicationServerKey`.
- `Subscription::new(endpoint, p256dh, auth)`, `from_json` (the browser's `toJSON()`), `from_parts` (the stored
  columns) and `without_keys` (a push without payload).
- `SendReport`: `status()`, `is_success()`, `is_expired()` (404 and 410), `is_timeout()`, `reason()`,
  `response_body()` (first 500 characters), `retry_after()` and `endpoint()`. Transport failures and timeouts are
  reports without a status.
- `ClientConfig`: `padding`, default `ttl` and `urgency`, `timeouts`, `max_concurrency`, `logging`; `Vapid` has
  `with_expiration` (12 hours by default, at most 24).

### Errors

An `Error` means the request could not be built: `Subscription` (invalid endpoint or keys),
`UnsupportedContentEncoding`, `Vapid` (unusable keys or subject), `PayloadTooLarge` (over 4078 bytes), `Message` (a
payload that cannot be built), `MessageValidation` (a declarative message without title or navigate URL), `Options`
(an invalid topic), `Encryption` and `Config`.
Everything the push service answers is a `SendReport`. The crate does not retry on its own; a queued notification is
retried by the framework's queue.

## How it works

- **VAPID (RFC 8292).** Every request carries `Authorization: vapid t=<JWT>, k=<public key>`. The JWT is ES256 with
  the header `{"typ":"JWT","alg":"ES256"}` and the claims `aud` (the origin of the endpoint), `exp` (12 hours ahead by
  default) and `sub`. It is reused per push service for half its lifetime.
- **Encryption (RFC 8291, `aes128gcm` of RFC 8188).** A fresh P-256 key and 16-byte salt per message, ECDH with the
  browser's `p256dh`, HKDF-SHA256 with its `auth` secret, AES-128-GCM over one 4096-byte record, with the padding of
  `WEBPUSH_AUTOMATIC_PADDING`. The test suite checks the RFC 8291 Appendix A vector byte for byte, and decrypts what the
  client sends as a browser would.
- **Delivery (RFC 8030).** `POST` to the endpoint with `TTL`, `Content-Encoding: aes128gcm`, `Content-Type`, and
  `Urgency` and `Topic` when set.
- **`aesgcm` is not supported.** The legacy draft coding is accepted in stored subscriptions, but the message is sent
  as `aes128gcm`. The coding is the sender's choice and is not bound to the subscription, and every browser that
  supports Web Push today decrypts `aes128gcm`. (The PHP library still encrypts such subscriptions with `aesgcm`.) An
  unknown coding is an `UnsupportedContentEncoding` error.

Cryptography uses `ring` only; the few DER structures of an EC private key are read by a small parser in the crate.

## The `webpush:vapid` command

```shell
laravel webpush:vapid           # writes VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY into .env
laravel webpush:vapid --show    # prints new keys, changes nothing
laravel webpush:vapid --force   # replaces keys that are already set without asking
```

When keys are already set the command asks before replacing them, and a run without a terminal keeps them and exits
with status 1. (PHP asks only in production.)

## Feature flags

| Feature | Default | Enables |
| --- | --- | --- |
| `laravel` | yes | `WebPushConfig`, `WebPushServiceProvider`, the migration, `PushSubscription`, `HasPushSubscriptions`, the `WebPush` channel, its events and `webpush:vapid`. Depends on `laravel-rust` with default features off and `database` on. |
| `sqlite` | yes | The SQLite backend of `laravel-rust`. |
| `postgres`, `mysql` | no | The PostgreSQL or MySQL backend. |

With `--no-default-features` you get `WebPushClient`, `VapidKeys`, `Vapid`, `Subscription`, the message builders and
the error and report types. The HTTP stack (`reqwest` 0.13 with rustls and the `ring` provider) matches
`laravel-rust`, so applications compile one copy.

## Coverage of the PHP package

| PHP package | Here |
| --- | --- |
| `WebPushChannel` | `WebPush` channel (`webpush`): every subscription, concurrently. |
| `WebPushMessage`, `DeclarativeWebPushMessage` | Same builders and the same `toArray()` JSON. |
| `options(['TTL', 'urgency', 'topic', 'contentType'])` | `Options` and `ttl`, `urgency`, `topic`. `batchSize` and `requestConcurrency` are `WEBPUSH_MAX_CONCURRENCY`. |
| `HasPushSubscriptions`, `PushSubscription` | Same methods and semantics, with an integer owner key. |
| `NotificationSent`, `NotificationFailed` | `WebPushNotificationSent`, `WebPushNotificationFailed`, without the notifiable. |
| Expired subscriptions deleted (404, 410) | Yes, for stored subscriptions. |
| `webpush:vapid` with `--show` and `--force` | Yes; asks before replacing keys in every environment. |
| Config `vapid.*`, `table_name`, `database_connection`, `automatic_padding` | Same variables, plus TTL, urgency, timeout, concurrency and logging. |
| Migration (`morphs`, `endpoint` 1024 ASCII unique, keys, encoding, timestamps) | Yes, as one migration. |
| `aesgcm` content encoding | Not supported; sent as `aes128gcm` (see above). |
| `config('webpush.model')`, a custom subscription model | Not ported: the model is `PushSubscription`. |
| `client_options` (Guzzle or Laravel HTTP client options) | Not ported as free-form options: `WEBPUSH_TIMEOUT`, `WEBPUSH_MAX_CONCURRENCY` and `WEBPUSH_LOGGING` are typed keys, and the system proxy variables (`HTTPS_PROXY`, `ALL_PROXY`) apply. |
| `ReportHandlerInterface` to replace the report handler | Not ported: listen for the two events instead. |
| Publishing config and migration stubs | Not needed: config comes from the environment and the migration runs with `laravel migrate`. |
| Owners with string keys | Not supported: `subscribable_id` is an integer, as `morphs` creates it. |

The migration runs on the connection `laravel migrate` uses (pass `--database` to choose one); `WEBPUSH_DB_CONNECTION`
tells the package helpers and the channel where to find the table.

## Testing

```shell
cargo test
cargo test --no-default-features
```

Tests use local mock push services, keys generated in the test or the public RFC 8291 test vectors, a fake browser that
decrypts every request, and the framework's in-memory SQLite. They never call a real push service. In your application,
use `notification::fake()` and `sent.message::<WebPush>()` to assert on notifications.

## OzSuite packages

OzSuite is a family of open-source packages for Laravel Rust, maintained by Özkan Özcan. The full, up-to-date list lives at [ozkanozcan/laravel-rust-packages](https://github.com/ozkanozcan/laravel-rust-packages).

## Support and custom work

This package is built and maintained by [Özkan Özcan](https://ozkanozcan.com). See it running in the
[live demo](https://rustdemo.ozkanozcan.com).

Need a fix sooner, a custom feature, a port of another Laravel package, or a project moved to Laravel Rust?
[Hire me](https://ozkanozcan.com/laravel-rust/?utm_source=github&utm_medium=readme&utm_campaign=laravel-webpush-rust): I reply within one working day.

## License

MIT. See [LICENSE](LICENSE).
