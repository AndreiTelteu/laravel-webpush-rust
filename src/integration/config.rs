use std::path::Path;

use ::laravel::config::Section;
use ::laravel::db::{self, Builder};
use ::laravel::time::ExactDuration;

use crate::client::ClientConfig;
use crate::encryption::Padding;
use crate::error::{Error, Result};
use crate::options::Urgency;
use crate::vapid::{Vapid, VapidKeys};

/// The `webpush` configuration section, read from the environment (the PHP `config/webpush.php`).
///
/// VAPID comes from `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY`, or from `VAPID_PEM_FILE` (which
/// wins when set). The subject is `VAPID_SUBJECT`, or `APP_URL` when unset. Without keys the
/// client sends no `Authorization` header; generate keys with `webpush:vapid`.
///
/// Override single fields in `src/app.rs` with `config.section_mut::<WebPushConfig>().ttl = 3600`.
/// The private key is redacted from `Debug` output.
#[derive(Clone, Section)]
pub struct WebPushConfig {
    /// The VAPID `sub`: a `mailto:` address or an `https:` URL. Defaults to `APP_URL`.
    #[env("VAPID_SUBJECT")]
    pub subject: Option<String>,
    /// The VAPID public key, unpadded base64url.
    #[env("VAPID_PUBLIC_KEY")]
    pub public_key: Option<String>,
    /// The VAPID private key, unpadded base64url.
    #[env("VAPID_PRIVATE_KEY")]
    pub private_key: Option<String>,
    /// A PEM file with the VAPID key (SEC1 or PKCS#8), relative to the application root.
    #[env("VAPID_PEM_FILE")]
    pub pem_file: Option<String>,
    /// The subscriptions table.
    #[env("WEBPUSH_DB_TABLE", default = "push_subscriptions")]
    pub table: String,
    /// The database connection of the subscriptions table. The default connection when unset.
    #[env("WEBPUSH_DB_CONNECTION")]
    pub connection: Option<String>,
    /// Payload padding: `true` (2820 bytes), `false` or a byte count.
    #[env("WEBPUSH_AUTOMATIC_PADDING")]
    pub automatic_padding: Padding,
    /// TTL in seconds when a message sets none. Four weeks by default.
    #[env("WEBPUSH_TTL", default = crate::client::DEFAULT_TTL)]
    pub ttl: u32,
    /// Urgency when a message sets none: `very-low`, `low`, `normal` or `high`.
    #[env("WEBPUSH_URGENCY")]
    pub urgency: Option<Urgency>,
    /// Request timeout.
    #[env("WEBPUSH_TIMEOUT", seconds, default = 30)]
    pub timeout: ExactDuration,
    /// Connect timeout.
    #[env("WEBPUSH_CONNECT_TIMEOUT", seconds, default = 10)]
    pub connect_timeout: ExactDuration,
    /// How many subscriptions are sent to at the same time.
    #[env("WEBPUSH_MAX_CONCURRENCY", default = 20)]
    pub max_concurrency: usize,
    /// Emit a debug log line for every request.
    #[env("WEBPUSH_LOGGING", default = false)]
    pub logging: bool,
}

impl std::fmt::Debug for WebPushConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebPushConfig")
            .field("subject", &self.subject)
            .field("public_key", &self.public_key)
            .field("private_key", &self.private_key.as_ref().map(|_| "<redacted>"))
            .field("pem_file", &self.pem_file)
            .field("table", &self.table)
            .field("connection", &self.connection)
            .field("automatic_padding", &self.automatic_padding)
            .field("ttl", &self.ttl)
            .field("urgency", &self.urgency)
            .finish_non_exhaustive()
    }
}

fn non_empty(value: Option<&String>) -> Option<&str> {
    value.map(|value| value.trim()).filter(|value| !value.is_empty())
}

impl WebPushConfig {
    /// The section of the running application, or the defaults when the provider is not
    /// registered.
    #[must_use]
    pub fn current() -> Self {
        ::laravel::config().get::<Self>().cloned().unwrap_or_default()
    }

    /// The VAPID key pair, from `VAPID_PEM_FILE` or the two keys. `None` when neither is set.
    /// A relative PEM path is resolved against `base_path`.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when the keys are set but unusable.
    pub fn vapid_keys(&self, base_path: &Path) -> Result<Option<VapidKeys>> {
        if let Some(file) = non_empty(self.pem_file.as_ref()) {
            let path = Path::new(file);
            let path = if path.is_relative() {
                base_path.join(path)
            } else {
                path.to_path_buf()
            };

            return VapidKeys::from_pem_file(path).map(Some);
        }

        match (
            non_empty(self.public_key.as_ref()),
            non_empty(self.private_key.as_ref()),
        ) {
            (None, None) => Ok(None),
            (Some(public), Some(private)) => VapidKeys::from_base64(public, private).map(Some),
            _ => Err(Error::Vapid(
                "set both VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY, or neither".to_owned(),
            )),
        }
    }

    /// The framework-independent client settings. `app_url` is the subject when `VAPID_SUBJECT`
    /// is unset.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] for unusable keys or subject.
    pub fn client_config(&self, app_url: &str, base_path: &Path) -> Result<ClientConfig> {
        let vapid = match self.vapid_keys(base_path)? {
            Some(keys) => {
                let subject = non_empty(self.subject.as_ref()).unwrap_or(app_url);

                Some(Vapid::new(keys, subject)?)
            }
            None => None,
        };

        Ok(ClientConfig {
            vapid,
            padding: self.automatic_padding,
            ttl: self.ttl,
            urgency: self.urgency,
            timeout: self.timeout.into(),
            connect_timeout: self.connect_timeout.into(),
            max_concurrency: self.max_concurrency,
            logging: self.logging,
        })
    }

    /// A query on the configured subscriptions table and connection (`WEBPUSH_DB_TABLE`,
    /// `WEBPUSH_DB_CONNECTION`).
    ///
    /// Use it instead of [`PushSubscription::query`](crate::PushSubscription), which always reads
    /// `push_subscriptions` on the default connection.
    pub fn table(&self) -> Builder {
        let builder = db::table(self.table.clone());

        match non_empty(self.connection.as_ref()) {
            Some(connection) => builder.connection(connection.to_owned()),
            None => builder,
        }
    }
}
