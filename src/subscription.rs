//! `Subscription`, a browser's push subscription, and its `ContentEncoding`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::{decode_base64, encode_base64url};
use crate::error::{Error, Result};

/// The content coding a subscription asked for (`PushManager.supportedContentEncodings`).
///
/// Only `aes128gcm` (RFC 8291) is implemented. The legacy `aesgcm` draft coding is accepted when
/// it is read, but the message is still sent as `aes128gcm`: the coding is chosen by the sender,
/// not bound to the subscription, and every browser that supports Web Push today (Chrome, Edge,
/// Firefox, Safari, Opera, Samsung Internet) decrypts `aes128gcm`. The PHP library still encrypts
/// such subscriptions with `aesgcm`; this crate does not implement that obsolete draft.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ContentEncoding {
    /// `aes128gcm`, RFC 8188 and RFC 8291.
    #[default]
    Aes128Gcm,
    /// `aesgcm`, the pre-standard draft. Sent as `aes128gcm`.
    AesGcm,
}

impl ContentEncoding {
    /// Parse the stored name. An empty value is `aes128gcm`, as in the PHP channel.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedContentEncoding`] for any other name.
    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "aes128gcm" => Ok(Self::Aes128Gcm),
            "aesgcm" => Ok(Self::AesGcm),
            _ => Err(Error::UnsupportedContentEncoding(name.to_owned())),
        }
    }

    /// The stored name, `aes128gcm` or `aesgcm`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes128gcm",
            Self::AesGcm => "aesgcm",
        }
    }

    /// The coding the message is sent with: always `aes128gcm`.
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        "aes128gcm"
    }
}

impl fmt::Display for ContentEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The receiver keys of a subscription.
#[derive(Clone, PartialEq, Eq)]
struct Keys {
    p256dh: [u8; 65],
    auth: [u8; 16],
}

/// A browser's push subscription: the push service endpoint and the keys the payload is encrypted
/// for (`PushSubscription.toJSON()`).
///
/// `p256dh` is the 65-byte uncompressed P-256 public key and `auth` the 16-byte secret. Both are
/// accepted as base64url or standard base64, padded or not, and checked when the subscription is
/// built. A subscription without keys can only receive a push without payload, as in the PHP
/// library.
///
/// It serializes to and from the browser's JSON, `{"endpoint", "keys": {"p256dh", "auth"}}`, with
/// an optional `contentEncoding`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SubscriptionJson", into = "SubscriptionJson")]
pub struct Subscription {
    endpoint: String,
    keys: Option<Keys>,
    content_encoding: ContentEncoding,
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subscription")
            .field("endpoint", &self.endpoint)
            .field("p256dh", &self.p256dh().map(|key| encode_base64url(key)))
            .field("auth", &self.auth().map(|_| "<redacted>"))
            .field("content_encoding", &self.content_encoding)
            .finish()
    }
}

impl Subscription {
    /// A subscription with its keys, sent with `aes128gcm`.
    ///
    /// # Errors
    ///
    /// [`Error::Subscription`] when the endpoint is not an `https:` (or `http:`) URL, `p256dh` is
    /// not a 65-byte uncompressed point or `auth` is not 16 bytes.
    pub fn new(endpoint: impl Into<String>, p256dh: &str, auth: &str) -> Result<Self> {
        Self::from_parts(endpoint, Some(p256dh), Some(auth), None)
    }

    /// A subscription without keys: only a push without payload can reach it.
    ///
    /// # Errors
    ///
    /// [`Error::Subscription`] when the endpoint is not a URL.
    pub fn without_keys(endpoint: impl Into<String>) -> Result<Self> {
        Self::from_parts(endpoint, None, None, None)
    }

    /// A subscription from the stored columns: `endpoint`, `public_key`, `auth_token` and
    /// `content_encoding`. Empty strings count as missing.
    ///
    /// # Errors
    ///
    /// [`Error::Subscription`] for an invalid endpoint or key, or only one of the two keys, and
    /// [`Error::UnsupportedContentEncoding`] for an unknown coding.
    pub fn from_parts(
        endpoint: impl Into<String>,
        p256dh: Option<&str>,
        auth: Option<&str>,
        content_encoding: Option<&str>,
    ) -> Result<Self> {
        let endpoint = endpoint.into().trim().to_owned();
        let url =
            reqwest::Url::parse(&endpoint).map_err(|_| Error::Subscription("the endpoint is not a URL".to_owned()))?;

        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err(Error::Subscription(
                "the endpoint must be an http: or https: URL".to_owned(),
            ));
        }

        let keys = match (present(p256dh), present(auth)) {
            (None, None) => None,
            (Some(p256dh), Some(auth)) => Some(Keys {
                p256dh: decode_base64(p256dh)
                    .and_then(|bytes| <[u8; 65]>::try_from(bytes).ok())
                    .filter(|point| point[0] == 0x04)
                    .ok_or_else(|| {
                        Error::Subscription("p256dh is not a 65-byte uncompressed P-256 public key".to_owned())
                    })?,
                auth: decode_base64(auth)
                    .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                    .ok_or_else(|| Error::Subscription("auth is not a 16-byte secret".to_owned()))?,
            }),
            _ => {
                return Err(Error::Subscription(
                    "p256dh and auth must both be set, or both be empty".to_owned(),
                ));
            }
        };

        Ok(Self {
            endpoint,
            keys,
            content_encoding: ContentEncoding::parse(content_encoding.unwrap_or_default())?,
        })
    }

    /// Parse the JSON of `PushSubscription.toJSON()` in the browser.
    ///
    /// # Errors
    ///
    /// [`Error::Subscription`] when the JSON or a value in it is invalid.
    pub fn from_json(json: &str) -> Result<Self> {
        let parsed: SubscriptionJson =
            serde_json::from_str(json).map_err(|error| Error::Subscription(format!("invalid JSON: {error}")))?;

        Self::try_from(parsed)
    }

    /// Set the content coding the subscription asked for.
    #[must_use]
    pub fn with_content_encoding(mut self, content_encoding: ContentEncoding) -> Self {
        self.content_encoding = content_encoding;
        self
    }

    /// The push service URL.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The origin of the endpoint, such as `https://fcm.googleapis.com`: the VAPID `aud`.
    #[must_use]
    pub fn audience(&self) -> String {
        reqwest::Url::parse(&self.endpoint)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default()
    }

    /// The 65-byte receiver public key, when the subscription has keys.
    #[must_use]
    pub fn p256dh(&self) -> Option<&[u8; 65]> {
        self.keys.as_ref().map(|keys| &keys.p256dh)
    }

    /// The 16-byte authentication secret, when the subscription has keys.
    #[must_use]
    pub fn auth(&self) -> Option<&[u8; 16]> {
        self.keys.as_ref().map(|keys| &keys.auth)
    }

    /// Whether a payload can be encrypted for this subscription.
    #[must_use]
    pub fn has_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// The content coding the subscription asked for.
    #[must_use]
    pub fn content_encoding(&self) -> ContentEncoding {
        self.content_encoding
    }
}

/// A value that is set and not blank.
fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// The browser's JSON form.
#[derive(Serialize, Deserialize)]
struct SubscriptionJson {
    endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keys: Option<KeysJson>,
    #[serde(rename = "contentEncoding", default, skip_serializing_if = "Option::is_none")]
    content_encoding: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct KeysJson {
    #[serde(default)]
    p256dh: Option<String>,
    #[serde(default)]
    auth: Option<String>,
}

impl TryFrom<SubscriptionJson> for Subscription {
    type Error = Error;

    fn try_from(json: SubscriptionJson) -> Result<Self> {
        let (p256dh, auth) = json.keys.map(|keys| (keys.p256dh, keys.auth)).unwrap_or_default();

        Self::from_parts(
            json.endpoint,
            p256dh.as_deref(),
            auth.as_deref(),
            json.content_encoding.as_deref(),
        )
    }
}

impl From<Subscription> for SubscriptionJson {
    fn from(subscription: Subscription) -> Self {
        Self {
            keys: subscription.keys.as_ref().map(|keys| KeysJson {
                p256dh: Some(encode_base64url(&keys.p256dh)),
                auth: Some(encode_base64url(&keys.auth)),
            }),
            content_encoding: Some(subscription.content_encoding.as_str().to_owned()),
            endpoint: subscription.endpoint,
        }
    }
}
