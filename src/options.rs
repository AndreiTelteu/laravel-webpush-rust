//! Per-message delivery options (RFC 8030): `TTL`, `Urgency`, `Topic` and the `Content-Type`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// How urgent a message is (RFC 8030 section 5.3). Devices on battery may hold back low urgency
/// messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Urgency {
    /// `very-low`: advertisements.
    VeryLow,
    /// `low`: topic updates.
    Low,
    /// `normal`: chat messages, calendar events.
    Normal,
    /// `high`: incoming calls, time-sensitive alerts.
    High,
}

impl Urgency {
    /// The header value, such as `very-low`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VeryLow => "very-low",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }

    /// Parse a header value.
    ///
    /// # Errors
    ///
    /// [`Error::Options`] for anything but `very-low`, `low`, `normal` and `high`.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "very-low" => Ok(Self::VeryLow),
            "low" => Ok(Self::Low),
            "normal" => Ok(Self::Normal),
            "high" => Ok(Self::High),
            _ => Err(Error::Options(format!(
                "urgency must be very-low, low, normal or high, not `{value}`"
            ))),
        }
    }
}

impl std::str::FromStr for Urgency {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl fmt::Display for Urgency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The options of one message, the PHP `options([...])` array: `TTL`, `urgency`, `topic` and
/// `contentType`. Unset values fall back to the client's defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    /// How long, in seconds, the push service keeps an undelivered message (`TTL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// The `Urgency` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urgency: Option<Urgency>,
    /// The `Topic` header: a newer message with the same topic replaces an undelivered one. At
    /// most 32 characters of the base64url alphabet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// The `Content-Type` of the request (`contentType`). Defaults to `application/octet-stream`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

impl Options {
    /// No options: the client's defaults apply.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the TTL in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: u32) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// Set the urgency.
    #[must_use]
    pub fn urgency(mut self, urgency: Urgency) -> Self {
        self.urgency = Some(urgency);
        self
    }

    /// Set the topic.
    #[must_use]
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.topic = Some(topic.into());
        self
    }

    /// Set the request content type.
    #[must_use]
    pub fn content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Check the topic against RFC 8030 section 5.4.
    ///
    /// # Errors
    ///
    /// [`Error::Options`] when the topic is empty, longer than 32 characters or uses characters
    /// outside the base64url alphabet.
    pub fn validate(&self) -> Result<()> {
        if let Some(topic) = &self.topic {
            let valid = !topic.is_empty()
                && topic.len() <= 32
                && topic
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');

            if !valid {
                return Err(Error::Options(format!(
                    "the topic `{topic}` must be 1 to 32 characters of A-Z, a-z, 0-9, - and _"
                )));
            }
        }

        if self
            .content_type
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.contains(['\r', '\n']))
        {
            return Err(Error::Options(
                "the content type is not a valid header value".to_owned(),
            ));
        }

        Ok(())
    }
}
