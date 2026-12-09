//! The Web Push client (`WebPushClient`) and the per-subscription `SendReport`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant, SystemTime};

use futures_util::future::join_all;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};

use crate::encryption::{Padding, encrypt};
use crate::error::{Error, Result};
use crate::options::{Options, Urgency};
use crate::subscription::Subscription;
use crate::vapid::Vapid;

/// The default TTL, four weeks, as the PHP library uses.
pub const DEFAULT_TTL: u32 = 2_419_200;

/// The request content type when a message sets none.
pub const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

/// How much of a refused response body a report keeps.
const BODY_EXCERPT: usize = 500;

/// Settings of a [`WebPushClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// VAPID keys and subject. Without them no `Authorization` header is sent, which most push
    /// services refuse.
    pub vapid: Option<Vapid>,
    /// Payload padding (`WEBPUSH_AUTOMATIC_PADDING`).
    pub padding: Padding,
    /// TTL in seconds when a message sets none (`WEBPUSH_TTL`).
    pub ttl: u32,
    /// Urgency when a message sets none (`WEBPUSH_URGENCY`).
    pub urgency: Option<Urgency>,
    /// Total request timeout (`WEBPUSH_TIMEOUT`).
    pub timeout: Duration,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// How many subscriptions [`WebPushClient::send_many`] sends to at the same time.
    pub max_concurrency: usize,
    /// Emit a `tracing` debug event for every request (the endpoint's origin, never its path).
    pub logging: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            vapid: None,
            padding: Padding::Automatic,
            ttl: DEFAULT_TTL,
            urgency: None,
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_concurrency: 20,
            logging: false,
        }
    }
}

impl ClientConfig {
    /// A configuration with VAPID and the defaults.
    #[must_use]
    pub fn new(vapid: Vapid) -> Self {
        Self {
            vapid: Some(vapid),
            ..Self::default()
        }
    }

    /// Set the padding.
    #[must_use]
    pub fn padding(mut self, padding: Padding) -> Self {
        self.padding = padding;
        self
    }

    /// Set the default TTL in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: u32) -> Self {
        self.ttl = seconds;
        self
    }

    /// Set the default urgency.
    #[must_use]
    pub fn urgency(mut self, urgency: Urgency) -> Self {
        self.urgency = Some(urgency);
        self
    }

    /// Set the total and connect timeouts.
    #[must_use]
    pub fn timeouts(mut self, timeout: Duration, connect_timeout: Duration) -> Self {
        self.timeout = timeout;
        self.connect_timeout = connect_timeout;
        self
    }

    /// Set how many subscriptions are sent to at the same time (at least 1).
    #[must_use]
    pub fn max_concurrency(mut self, concurrency: usize) -> Self {
        self.max_concurrency = concurrency;
        self
    }

    /// Turn the debug event on or off.
    #[must_use]
    pub fn logging(mut self, enabled: bool) -> Self {
        self.logging = enabled;
        self
    }
}

/// What the push service answered for one subscription (`MessageSentReport`).
///
/// Transport failures and timeouts are reports too, without a status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    endpoint: String,
    status: Option<u16>,
    reason: String,
    body: Option<String>,
    retry_after: Option<Duration>,
    timed_out: bool,
}

impl SendReport {
    /// A report for an HTTP answer.
    #[must_use]
    pub fn from_response(endpoint: impl Into<String>, status: u16, body: Option<String>) -> Self {
        let reason = if (200..300).contains(&status) {
            "OK".to_owned()
        } else {
            reqwest::StatusCode::from_u16(status)
                .ok()
                .and_then(|code| code.canonical_reason())
                .map_or_else(
                    || format!("Push service responded with status code {status}"),
                    str::to_owned,
                )
        };

        Self {
            endpoint: endpoint.into(),
            status: Some(status),
            reason,
            body,
            retry_after: None,
            timed_out: false,
        }
    }

    /// A report for a request that got no answer.
    #[must_use]
    pub fn from_transport_error(endpoint: impl Into<String>, reason: impl Into<String>, timed_out: bool) -> Self {
        Self {
            endpoint: endpoint.into(),
            status: None,
            reason: reason.into(),
            body: None,
            retry_after: None,
            timed_out,
        }
    }

    /// The subscription endpoint the message was posted to (`getEndpoint`).
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The HTTP status, `None` when no answer came.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Whether the push service accepted the message (a 2xx status, normally `201 Created`).
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status.is_some_and(|status| (200..300).contains(&status))
    }

    /// Whether sending failed.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        !self.is_success()
    }

    /// Whether the subscription is gone and should be deleted: `404 Not Found` or `410 Gone`
    /// (`isSubscriptionExpired`).
    #[must_use]
    pub fn is_expired(&self) -> bool {
        matches!(self.status, Some(404 | 410))
    }

    /// Whether the request timed out.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.timed_out
    }

    /// `OK`, the status reason (`Gone`, `Too Many Requests`, ...) or the transport error
    /// (`getReason`).
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The first 500 characters of the body of a refused request (`getResponseContent`).
    #[must_use]
    pub fn response_body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// How long the push service asked to wait, from `Retry-After` on a 429 or 503.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }
}

/// An async Web Push client: encrypts payloads (RFC 8291, `aes128gcm`), signs VAPID JWTs
/// (RFC 8292) and posts to each subscription's endpoint (RFC 8030).
///
/// VAPID headers are cached per push service origin for half of their lifetime. Cloning is not
/// offered; share it in an `Arc`.
pub struct WebPushClient {
    config: ClientConfig,
    http: reqwest::Client,
    authorizations: Mutex<HashMap<String, (String, Instant)>>,
}

impl fmt::Debug for WebPushClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPushClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WebPushClient {
    /// Build a client.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] when the padding is too large or the HTTP client cannot be built.
    pub fn new(config: ClientConfig) -> Result<Self> {
        install_tls_provider();
        config.padding.validate()?;

        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .build()
            .map_err(|error| Error::Config(error.without_url().to_string()))?;

        Ok(Self {
            config,
            http,
            authorizations: Mutex::new(HashMap::new()),
        })
    }

    /// The settings this client was built with.
    #[must_use]
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Encrypt `payload` for the subscription and post it (`sendOneNotification`). An empty
    /// payload, or a subscription without keys, sends a push without a body.
    ///
    /// # Errors
    ///
    /// Only when the request cannot be built: [`Error::PayloadTooLarge`], [`Error::Options`],
    /// [`Error::Encryption`] or [`Error::Vapid`]. Every answer of the push service, and transport
    /// failures and timeouts, are in the [`SendReport`].
    pub async fn send(&self, subscription: &Subscription, payload: &[u8], options: &Options) -> Result<SendReport> {
        options.validate()?;

        let request = self.request(subscription, payload, options)?;

        Ok(self.deliver(subscription.endpoint(), request).await)
    }

    /// Send the same payload to several subscriptions, at most
    /// [`max_concurrency`](ClientConfig::max_concurrency) at a time, and return one result per
    /// subscription in the same order. A failing subscription never stops the others.
    pub async fn send_many(
        &self,
        subscriptions: &[Subscription],
        payload: &[u8],
        options: &Options,
    ) -> Vec<Result<SendReport>> {
        let mut results = Vec::with_capacity(subscriptions.len());

        for chunk in subscriptions.chunks(self.config.max_concurrency.max(1)) {
            results.extend(
                join_all(
                    chunk
                        .iter()
                        .map(|subscription| self.send(subscription, payload, options)),
                )
                .await,
            );
        }

        results
    }

    fn request(
        &self,
        subscription: &Subscription,
        payload: &[u8],
        options: &Options,
    ) -> Result<reqwest::RequestBuilder> {
        let ttl = options.ttl.unwrap_or(self.config.ttl);
        let mut request = self.http.post(subscription.endpoint()).header("TTL", ttl.to_string());

        request = match (subscription.p256dh(), subscription.auth()) {
            (Some(p256dh), Some(auth)) if !payload.is_empty() => {
                let body = encrypt(payload, p256dh, auth, self.config.padding)?;

                request
                    .header(
                        CONTENT_TYPE,
                        options.content_type.as_deref().unwrap_or(DEFAULT_CONTENT_TYPE),
                    )
                    .header(CONTENT_ENCODING, subscription.content_encoding().wire_name())
                    .body(body)
            }
            _ => request.header(CONTENT_LENGTH, "0").body(Vec::new()),
        };

        if let Some(urgency) = options.urgency.or(self.config.urgency) {
            request = request.header("Urgency", urgency.as_str());
        }

        if let Some(topic) = &options.topic {
            request = request.header("Topic", topic.as_str());
        }

        if let Some(vapid) = &self.config.vapid {
            request = request.header(AUTHORIZATION, self.authorization(vapid, &subscription.audience())?);
        }

        Ok(request)
    }

    fn authorization(&self, vapid: &Vapid, audience: &str) -> Result<String> {
        let fresh_for = vapid.expiration() / 2;

        if let Ok(cache) = self.authorizations.lock()
            && let Some((header, created)) = cache.get(audience)
            && created.elapsed() < fresh_for
        {
            return Ok(header.clone());
        }

        let header = vapid.authorization(audience, SystemTime::now())?;

        if let Ok(mut cache) = self.authorizations.lock() {
            cache.insert(audience.to_owned(), (header.clone(), Instant::now()));
        }

        Ok(header)
    }

    async fn deliver(&self, endpoint: &str, request: reqwest::RequestBuilder) -> SendReport {
        if self.config.logging {
            let origin = reqwest::Url::parse(endpoint)
                .map(|url| url.origin().ascii_serialization())
                .unwrap_or_default();

            tracing::debug!(%origin, "[LaravelWebPush] Sending message");
        }

        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                let timed_out = error.is_timeout();

                return SendReport::from_transport_error(endpoint, error.without_url().to_string(), timed_out);
            }
        };

        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let body = if response.status().is_success() {
            None
        } else {
            response
                .text()
                .await
                .ok()
                .filter(|text| !text.trim().is_empty())
                .map(|text| text.chars().take(BODY_EXCERPT).collect())
        };
        let mut report = SendReport::from_response(endpoint, status, body);

        report.retry_after = retry_after;
        report
    }
}

// rustls 0.23.48 deprecates the ring provider because it lacks post-quantum key exchange, but the
// alternative compiles aws-lc's C sources, which laravel-rust avoids too.
#[allow(deprecated)]
fn install_tls_provider() {
    static INSTALL: Once = Once::new();

    // reqwest is built without a crypto provider and panics building any client without one, so
    // install ring unless the application already chose a provider.
    INSTALL.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}
