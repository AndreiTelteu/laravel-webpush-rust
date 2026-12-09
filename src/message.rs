//! `WebPushMessage` and `DeclarativeWebPushMessage`, the Rust counterparts of the PHP classes, and
//! `PushMessage`, which holds either.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::options::{Options, Urgency};

/// A notification action button (`{title, action, icon?}`, plus `navigate` in a declarative
/// message).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    /// The button label.
    pub title: String,
    /// The action id the service worker receives in `notificationclick`.
    pub action: String,
    /// The URL a declarative message opens for this action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub navigate: Option<String>,
    /// The button icon URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

impl Action {
    fn payload(&self) -> Value {
        let mut object = Map::new();

        object.insert("title".to_owned(), Value::String(self.title.clone()));
        object.insert("action".to_owned(), Value::String(self.action.clone()));

        if let Some(navigate) = &self.navigate {
            object.insert("navigate".to_owned(), Value::String(navigate.clone()));
        }

        if let Some(icon) = &self.icon {
            object.insert("icon".to_owned(), Value::String(icon.clone()));
        }

        Value::Object(object)
    }
}

/// A generic Web Push message: the JSON your service worker passes to
/// `registration.showNotification(title, options)` (the PHP `WebPushMessage`).
///
/// [`to_array`](Self::to_array) produces the same JSON as the PHP `toArray()`: unset and "empty"
/// fields (`false`, `""`, `"0"`, `0`, empty lists) are left out, as `array_filter` does, so the
/// same service worker works with both packages.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WebPushMessage {
    /// The notification title.
    pub title: Option<String>,
    /// The action buttons.
    pub actions: Vec<Action>,
    /// The badge image URL.
    pub badge: Option<String>,
    /// The body text.
    pub body: Option<String>,
    /// The text direction: `auto`, `ltr` or `rtl`.
    pub dir: Option<String>,
    /// The icon URL.
    pub icon: Option<String>,
    /// The image URL.
    pub image: Option<String>,
    /// The language tag.
    pub lang: Option<String>,
    /// Alert again when a notification with the same tag is replaced.
    pub renotify: Option<bool>,
    /// Keep the notification until the user acts on it (`requireInteraction`).
    pub require_interaction: Option<bool>,
    /// The tag that groups notifications.
    pub tag: Option<String>,
    /// The vibration pattern in milliseconds.
    pub vibrate: Vec<u32>,
    /// Arbitrary data for the service worker.
    pub data: Option<Value>,
    /// Delivery options; not part of the payload.
    pub options: Options,
}

impl WebPushMessage {
    /// An empty message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty message, like `new WebPushMessage`.
    #[must_use]
    pub fn create() -> Self {
        Self::default()
    }

    /// Set the title.
    #[must_use]
    pub fn title(mut self, value: impl Into<String>) -> Self {
        self.title = Some(value.into());
        self
    }

    /// Add an action button.
    #[must_use]
    pub fn action(mut self, title: impl Into<String>, action: impl Into<String>) -> Self {
        self.actions.push(Action {
            title: title.into(),
            action: action.into(),
            navigate: None,
            icon: None,
        });
        self
    }

    /// Add an action button with an icon (`action($title, $action, $icon)`).
    #[must_use]
    pub fn action_with_icon(
        mut self,
        title: impl Into<String>,
        action: impl Into<String>,
        icon: impl Into<String>,
    ) -> Self {
        self.actions.push(Action {
            title: title.into(),
            action: action.into(),
            navigate: None,
            icon: Some(icon.into()),
        });
        self
    }

    /// Set the badge URL.
    #[must_use]
    pub fn badge(mut self, value: impl Into<String>) -> Self {
        self.badge = Some(value.into());
        self
    }

    /// Set the body.
    #[must_use]
    pub fn body(mut self, value: impl Into<String>) -> Self {
        self.body = Some(value.into());
        self
    }

    /// Set the text direction.
    #[must_use]
    pub fn dir(mut self, value: impl Into<String>) -> Self {
        self.dir = Some(value.into());
        self
    }

    /// Set the icon URL.
    #[must_use]
    pub fn icon(mut self, value: impl Into<String>) -> Self {
        self.icon = Some(value.into());
        self
    }

    /// Set the image URL.
    #[must_use]
    pub fn image(mut self, value: impl Into<String>) -> Self {
        self.image = Some(value.into());
        self
    }

    /// Set the language.
    #[must_use]
    pub fn lang(mut self, value: impl Into<String>) -> Self {
        self.lang = Some(value.into());
        self
    }

    /// Set `renotify`. `false` is left out of the payload, as in PHP.
    #[must_use]
    pub fn renotify(mut self, value: bool) -> Self {
        self.renotify = Some(value);
        self
    }

    /// Set `requireInteraction`. `false` is left out of the payload, as in PHP.
    #[must_use]
    pub fn require_interaction(mut self, value: bool) -> Self {
        self.require_interaction = Some(value);
        self
    }

    /// Set the tag.
    #[must_use]
    pub fn tag(mut self, value: impl Into<String>) -> Self {
        self.tag = Some(value.into());
        self
    }

    /// Set the vibration pattern.
    #[must_use]
    pub fn vibrate(mut self, pattern: impl IntoIterator<Item = u32>) -> Self {
        self.vibrate = pattern.into_iter().collect();
        self
    }

    /// Set the data, any JSON value such as `json!({"id": 1})`.
    #[must_use]
    pub fn data(mut self, value: impl Into<Value>) -> Self {
        self.data = Some(value.into());
        self
    }

    /// Replace the delivery options (`options([...])`).
    #[must_use]
    pub fn options(mut self, options: Options) -> Self {
        self.options = options;
        self
    }

    /// Set the TTL in seconds (`options(['TTL' => ..])`).
    #[must_use]
    pub fn ttl(mut self, seconds: u32) -> Self {
        self.options.ttl = Some(seconds);
        self
    }

    /// Set the urgency.
    #[must_use]
    pub fn urgency(mut self, urgency: Urgency) -> Self {
        self.options.urgency = Some(urgency);
        self
    }

    /// Set the topic.
    #[must_use]
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.options.topic = Some(topic.into());
        self
    }

    /// The delivery options (`getOptions`).
    #[must_use]
    pub fn get_options(&self) -> &Options {
        &self.options
    }

    /// The payload as JSON (`toArray`).
    #[must_use]
    pub fn to_array(&self) -> Value {
        Value::Object(self.fields())
    }

    fn fields(&self) -> Map<String, Value> {
        let mut object = Map::new();

        put_text(&mut object, "title", self.title.as_deref());
        put_list(
            &mut object,
            "actions",
            self.actions.iter().map(Action::payload).collect(),
        );
        put_text(&mut object, "badge", self.badge.as_deref());
        put_text(&mut object, "body", self.body.as_deref());
        put_text(&mut object, "dir", self.dir.as_deref());
        put_text(&mut object, "icon", self.icon.as_deref());
        put_text(&mut object, "image", self.image.as_deref());
        put_text(&mut object, "lang", self.lang.as_deref());
        put_flag(&mut object, "renotify", self.renotify);
        put_flag(&mut object, "requireInteraction", self.require_interaction);
        put_text(&mut object, "tag", self.tag.as_deref());
        put_list(
            &mut object,
            "vibrate",
            self.vibrate.iter().map(|value| json!(value)).collect(),
        );
        put_value(&mut object, "data", self.data.as_ref());

        object
    }
}

/// A declarative Web Push message (W3C Push API, "declarative push message"): the browser shows
/// it without a service worker (the PHP `DeclarativeWebPushMessage`).
///
/// The payload is `{"web_push": 8030, "notification": {..}, "mutable"?: bool}`. `title` and
/// `navigate` are required. The request content type defaults to `application/json`, as in PHP;
/// replacing the options with [`options`](Self::options) drops that default, as in PHP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeclarativeWebPushMessage {
    /// The notification title. Required.
    pub title: Option<String>,
    /// The action buttons, each with a `navigate` URL.
    pub actions: Vec<Action>,
    /// The badge image URL.
    pub badge: Option<String>,
    /// The body text.
    pub body: Option<String>,
    /// The text direction.
    pub dir: Option<String>,
    /// The icon URL.
    pub icon: Option<String>,
    /// The image URL.
    pub image: Option<String>,
    /// The language tag.
    pub lang: Option<String>,
    /// Whether a service worker may change the notification before it is shown.
    pub mutable: Option<bool>,
    /// The URL opened when the notification is activated. Required.
    pub navigate: Option<String>,
    /// Alert again when a notification with the same tag is replaced.
    pub renotify: Option<bool>,
    /// Keep the notification until the user acts on it.
    pub require_interaction: Option<bool>,
    /// Show the notification without sound or vibration.
    pub silent: Option<bool>,
    /// The tag that groups notifications.
    pub tag: Option<String>,
    /// The time the notification refers to, in milliseconds since the epoch.
    pub timestamp: Option<i64>,
    /// The vibration pattern in milliseconds.
    pub vibrate: Vec<u32>,
    /// Arbitrary data.
    pub data: Option<Value>,
    /// Delivery options; not part of the payload.
    pub options: Options,
}

impl Default for DeclarativeWebPushMessage {
    fn default() -> Self {
        Self {
            title: None,
            actions: Vec::new(),
            badge: None,
            body: None,
            dir: None,
            icon: None,
            image: None,
            lang: None,
            mutable: None,
            navigate: None,
            renotify: None,
            require_interaction: None,
            silent: None,
            tag: None,
            timestamp: None,
            vibrate: Vec::new(),
            data: None,
            options: Options::new().content_type("application/json"),
        }
    }
}

impl DeclarativeWebPushMessage {
    /// An empty message whose request content type is `application/json`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty message, like `new DeclarativeWebPushMessage`.
    #[must_use]
    pub fn create() -> Self {
        Self::default()
    }

    /// Set the title.
    #[must_use]
    pub fn title(mut self, value: impl Into<String>) -> Self {
        self.title = Some(value.into());
        self
    }

    /// Add an action button that opens `navigate`.
    #[must_use]
    pub fn action(mut self, title: impl Into<String>, action: impl Into<String>, navigate: impl Into<String>) -> Self {
        self.actions.push(Action {
            title: title.into(),
            action: action.into(),
            navigate: Some(navigate.into()),
            icon: None,
        });
        self
    }

    /// Add an action button with an icon (`action($title, $action, $navigate, $icon)`).
    #[must_use]
    pub fn action_with_icon(
        mut self,
        title: impl Into<String>,
        action: impl Into<String>,
        navigate: impl Into<String>,
        icon: impl Into<String>,
    ) -> Self {
        self.actions.push(Action {
            title: title.into(),
            action: action.into(),
            navigate: Some(navigate.into()),
            icon: Some(icon.into()),
        });
        self
    }

    /// Set the badge URL.
    #[must_use]
    pub fn badge(mut self, value: impl Into<String>) -> Self {
        self.badge = Some(value.into());
        self
    }

    /// Set the body.
    #[must_use]
    pub fn body(mut self, value: impl Into<String>) -> Self {
        self.body = Some(value.into());
        self
    }

    /// Set the text direction.
    #[must_use]
    pub fn dir(mut self, value: impl Into<String>) -> Self {
        self.dir = Some(value.into());
        self
    }

    /// Set the icon URL.
    #[must_use]
    pub fn icon(mut self, value: impl Into<String>) -> Self {
        self.icon = Some(value.into());
        self
    }

    /// Set the image URL.
    #[must_use]
    pub fn image(mut self, value: impl Into<String>) -> Self {
        self.image = Some(value.into());
        self
    }

    /// Set the language.
    #[must_use]
    pub fn lang(mut self, value: impl Into<String>) -> Self {
        self.lang = Some(value.into());
        self
    }

    /// Set `mutable`. Unlike the other flags it is kept when `false`.
    #[must_use]
    pub fn mutable(mut self, value: bool) -> Self {
        self.mutable = Some(value);
        self
    }

    /// Set the URL opened when the notification is activated.
    #[must_use]
    pub fn navigate(mut self, value: impl Into<String>) -> Self {
        self.navigate = Some(value.into());
        self
    }

    /// Set `renotify`.
    #[must_use]
    pub fn renotify(mut self, value: bool) -> Self {
        self.renotify = Some(value);
        self
    }

    /// Set `requireInteraction`.
    #[must_use]
    pub fn require_interaction(mut self, value: bool) -> Self {
        self.require_interaction = Some(value);
        self
    }

    /// Set `silent`.
    #[must_use]
    pub fn silent(mut self, value: bool) -> Self {
        self.silent = Some(value);
        self
    }

    /// Set the tag.
    #[must_use]
    pub fn tag(mut self, value: impl Into<String>) -> Self {
        self.tag = Some(value.into());
        self
    }

    /// Set the timestamp in milliseconds since the epoch.
    #[must_use]
    pub fn timestamp(mut self, value: i64) -> Self {
        self.timestamp = Some(value);
        self
    }

    /// Set the vibration pattern.
    #[must_use]
    pub fn vibrate(mut self, pattern: impl IntoIterator<Item = u32>) -> Self {
        self.vibrate = pattern.into_iter().collect();
        self
    }

    /// Set the data.
    #[must_use]
    pub fn data(mut self, value: impl Into<Value>) -> Self {
        self.data = Some(value.into());
        self
    }

    /// Replace the delivery options, including the default content type.
    #[must_use]
    pub fn options(mut self, options: Options) -> Self {
        self.options = options;
        self
    }

    /// Set the TTL in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: u32) -> Self {
        self.options.ttl = Some(seconds);
        self
    }

    /// Set the urgency.
    #[must_use]
    pub fn urgency(mut self, urgency: Urgency) -> Self {
        self.options.urgency = Some(urgency);
        self
    }

    /// Set the topic.
    #[must_use]
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.options.topic = Some(topic.into());
        self
    }

    /// The delivery options (`getOptions`).
    #[must_use]
    pub fn get_options(&self) -> &Options {
        &self.options
    }

    /// The payload as JSON (`toArray`).
    ///
    /// # Errors
    ///
    /// [`Error::MessageValidation`] when `title` or `navigate` is blank (`MessageValidationFailed`).
    pub fn to_array(&self) -> Result<Value> {
        if self.title.as_deref().is_none_or(blank) {
            return Err(Error::MessageValidation(
                "\"title\" must be set for Declarative Web Push messages".to_owned(),
            ));
        }

        if self.navigate.as_deref().is_none_or(blank) {
            return Err(Error::MessageValidation(
                "\"navigate\" must be set for Declarative Web Push messages".to_owned(),
            ));
        }

        let mut notification = Map::new();

        put_text(&mut notification, "title", self.title.as_deref());
        put_list(
            &mut notification,
            "actions",
            self.actions.iter().map(Action::payload).collect(),
        );
        put_text(&mut notification, "badge", self.badge.as_deref());
        put_text(&mut notification, "body", self.body.as_deref());
        put_text(&mut notification, "dir", self.dir.as_deref());
        put_text(&mut notification, "icon", self.icon.as_deref());
        put_text(&mut notification, "image", self.image.as_deref());
        put_text(&mut notification, "lang", self.lang.as_deref());
        put_text(&mut notification, "navigate", self.navigate.as_deref());
        put_flag(&mut notification, "renotify", self.renotify);
        put_flag(&mut notification, "requireInteraction", self.require_interaction);
        put_flag(&mut notification, "silent", self.silent);
        put_text(&mut notification, "tag", self.tag.as_deref());

        if let Some(timestamp) = self.timestamp.filter(|timestamp| *timestamp != 0) {
            notification.insert("timestamp".to_owned(), json!(timestamp));
        }

        put_list(
            &mut notification,
            "vibrate",
            self.vibrate.iter().map(|value| json!(value)).collect(),
        );
        put_value(&mut notification, "data", self.data.as_ref());

        let mut payload = Map::new();

        payload.insert("web_push".to_owned(), json!(8030));
        payload.insert("notification".to_owned(), Value::Object(notification));

        if let Some(mutable) = self.mutable {
            payload.insert("mutable".to_owned(), Value::Bool(mutable));
        }

        Ok(Value::Object(payload))
    }
}

/// The message of the `webpush` channel: either kind. A notification returns a
/// [`WebPushMessage`] or a [`DeclarativeWebPushMessage`]; both convert into it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum PushMessage {
    /// A generic message for a service worker.
    Generic(WebPushMessage),
    /// A declarative message.
    Declarative(DeclarativeWebPushMessage),
}

impl From<WebPushMessage> for PushMessage {
    fn from(message: WebPushMessage) -> Self {
        Self::Generic(message)
    }
}

impl From<DeclarativeWebPushMessage> for PushMessage {
    fn from(message: DeclarativeWebPushMessage) -> Self {
        Self::Declarative(message)
    }
}

impl PushMessage {
    /// The payload as JSON.
    ///
    /// # Errors
    ///
    /// [`Error::MessageValidation`] for a declarative message without title or navigate URL.
    pub fn to_array(&self) -> Result<Value> {
        match self {
            Self::Generic(message) => Ok(message.to_array()),
            Self::Declarative(message) => message.to_array(),
        }
    }

    /// The payload bytes, the JSON text that is encrypted and sent.
    ///
    /// # Errors
    ///
    /// The same as [`to_array`](Self::to_array).
    pub fn payload(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&self.to_array()?).map_err(|error| Error::Message(error.to_string()))
    }

    /// The delivery options.
    #[must_use]
    pub fn options(&self) -> &Options {
        match self {
            Self::Generic(message) => &message.options,
            Self::Declarative(message) => &message.options,
        }
    }

    /// The generic message, if this is one.
    #[must_use]
    pub fn as_generic(&self) -> Option<&WebPushMessage> {
        match self {
            Self::Generic(message) => Some(message),
            Self::Declarative(_) => None,
        }
    }

    /// The declarative message, if this is one.
    #[must_use]
    pub fn as_declarative(&self) -> Option<&DeclarativeWebPushMessage> {
        match self {
            Self::Declarative(message) => Some(message),
            Self::Generic(_) => None,
        }
    }
}

/// PHP's `blank()`: empty or only whitespace.
fn blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// PHP's truthiness for a string: `""` and `"0"` are falsy.
fn put_text(object: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty() && *value != "0") {
        object.insert(key.to_owned(), Value::String(value.to_owned()));
    }
}

fn put_flag(object: &mut Map<String, Value>, key: &str, value: Option<bool>) {
    if value == Some(true) {
        object.insert(key.to_owned(), Value::Bool(true));
    }
}

fn put_list(object: &mut Map<String, Value>, key: &str, values: Vec<Value>) {
    if !values.is_empty() {
        object.insert(key.to_owned(), Value::Array(values));
    }
}

/// PHP's truthiness for mixed data: `null`, `false`, `0`, `0.0`, `""`, `"0"` and empty arrays and
/// objects are falsy.
fn put_value(object: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    let truthy = match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty() && text != "0",
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(fields)) => !fields.is_empty(),
    };

    if let Some(value) = value.filter(|_| truthy) {
        object.insert(key.to_owned(), value.clone());
    }
}
