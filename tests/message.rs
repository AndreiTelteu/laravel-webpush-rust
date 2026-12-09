//! The message builders: the JSON the PHP `toArray()` produces, so the same service worker works.

use laravel_webpush::{DeclarativeWebPushMessage, Error, Options, PushMessage, Urgency, WebPushMessage};
use serde_json::{Value, json};

#[test]
fn a_full_message_has_the_php_shape() {
    let message = WebPushMessage::create()
        .title("Approved!")
        .icon("/approved-icon.png")
        .body("Your account was approved!")
        .action("View account", "view_account")
        .action_with_icon("Dismiss", "dismiss", "/x.png")
        .badge("/badge.png")
        .dir("ltr")
        .image("/image.png")
        .lang("en")
        .renotify(true)
        .require_interaction(true)
        .tag("account")
        .vibrate([100, 50, 100])
        .data(json!({ "id": 7 }))
        .ttl(1000);

    assert_eq!(
        message.to_array(),
        json!({
            "title": "Approved!",
            "actions": [
                { "title": "View account", "action": "view_account" },
                { "title": "Dismiss", "action": "dismiss", "icon": "/x.png" },
            ],
            "badge": "/badge.png",
            "body": "Your account was approved!",
            "dir": "ltr",
            "icon": "/approved-icon.png",
            "image": "/image.png",
            "lang": "en",
            "renotify": true,
            "requireInteraction": true,
            "tag": "account",
            "vibrate": [100, 50, 100],
            "data": { "id": 7 },
        })
    );
    assert_eq!(message.get_options(), &Options::new().ttl(1000));
}

#[test]
fn falsy_values_are_left_out_like_array_filter() {
    let message = WebPushMessage::new()
        .title("")
        .body("0")
        .renotify(false)
        .require_interaction(false)
        .vibrate([])
        .tag("t");

    assert_eq!(message.to_array(), json!({ "tag": "t" }));
    assert_eq!(WebPushMessage::new().to_array(), json!({}));

    for data in [
        json!(null),
        json!(false),
        json!(0),
        json!(0.0),
        json!(""),
        json!("0"),
        json!([]),
        json!({}),
    ] {
        assert_eq!(WebPushMessage::new().data(data.clone()).to_array(), json!({}), "{data}");
    }

    for data in [json!(true), json!(1), json!("a"), json!([0]), json!({ "k": null })] {
        assert_eq!(
            WebPushMessage::new().data(data.clone()).to_array(),
            json!({ "data": data })
        );
    }
}

#[test]
fn options_are_not_part_of_the_payload() {
    let message = WebPushMessage::new()
        .title("T")
        .options(Options::new().ttl(60).topic("news"))
        .urgency(Urgency::High);

    assert_eq!(message.to_array(), json!({ "title": "T" }));
    assert_eq!(message.get_options().ttl, Some(60));
    assert_eq!(message.get_options().topic.as_deref(), Some("news"));
    assert_eq!(message.get_options().urgency, Some(Urgency::High));
}

#[test]
fn a_declarative_message_has_the_8030_shape() {
    let message = DeclarativeWebPushMessage::create()
        .title("Approved!")
        .icon("/approved-icon.png")
        .body("Your account was approved!")
        .action("View account", "view_account", "https://myapp.com/accounts")
        .action_with_icon("Help", "help", "https://myapp.com/help", "/help.png")
        .navigate("https://myapp.com")
        .badge("/b.png")
        .dir("rtl")
        .image("/i.png")
        .lang("ar")
        .renotify(true)
        .require_interaction(true)
        .silent(true)
        .tag("account")
        .timestamp(1_765_000_000_000)
        .vibrate([200])
        .data(json!(["x"]))
        .mutable(false);

    assert_eq!(
        message.to_array().unwrap(),
        json!({
            "web_push": 8030,
            "notification": {
                "title": "Approved!",
                "actions": [
                    { "title": "View account", "action": "view_account", "navigate": "https://myapp.com/accounts" },
                    { "title": "Help", "action": "help", "navigate": "https://myapp.com/help", "icon": "/help.png" },
                ],
                "badge": "/b.png",
                "body": "Your account was approved!",
                "dir": "rtl",
                "icon": "/approved-icon.png",
                "image": "/i.png",
                "lang": "ar",
                "navigate": "https://myapp.com",
                "renotify": true,
                "requireInteraction": true,
                "silent": true,
                "tag": "account",
                "timestamp": 1_765_000_000_000_i64,
                "vibrate": [200],
                "data": ["x"],
            },
            "mutable": false,
        })
    );
}

#[test]
fn a_declarative_message_needs_a_title_and_a_navigate_url() {
    let minimal = DeclarativeWebPushMessage::new()
        .title("T")
        .navigate("https://a.example");

    assert_eq!(
        minimal.to_array().unwrap(),
        json!({ "web_push": 8030, "notification": { "title": "T", "navigate": "https://a.example" } })
    );

    let no_title = DeclarativeWebPushMessage::new().navigate("https://a.example");
    let blank_navigate = DeclarativeWebPushMessage::new().title("T").navigate("  ");

    assert!(
        matches!(no_title.to_array(), Err(Error::MessageValidation(reason)) if reason.contains("\"title\" must be set"))
    );
    assert!(
        matches!(blank_navigate.to_array(), Err(Error::MessageValidation(reason)) if reason.contains("\"navigate\" must be set"))
    );
}

#[test]
fn a_push_message_without_a_title_fails_validation_in_both_array_and_payload() {
    let message = PushMessage::from(DeclarativeWebPushMessage::new().navigate("https://a.example"));

    assert!(matches!(message.to_array(), Err(Error::MessageValidation(_))));
    assert!(matches!(message.payload(), Err(Error::MessageValidation(_))));
    assert_eq!(
        message.payload().unwrap_err().to_string(),
        "Invalid Web Push message: \"title\" must be set for Declarative Web Push messages"
    );
}

#[test]
fn a_declarative_message_defaults_to_json_and_replacing_options_drops_it_like_php() {
    let message = DeclarativeWebPushMessage::new();

    assert_eq!(message.get_options().content_type.as_deref(), Some("application/json"));
    assert_eq!(
        message.clone().ttl(5).get_options().content_type.as_deref(),
        Some("application/json")
    );
    assert_eq!(message.options(Options::new().ttl(5)).get_options().content_type, None);
}

#[test]
fn push_messages_wrap_either_kind_and_survive_a_queue() {
    let generic: PushMessage = WebPushMessage::new().title("Hi").data(json!({ "id": 1 })).into();
    let declarative: PushMessage = DeclarativeWebPushMessage::new()
        .title("Hi")
        .navigate("https://a.example")
        .into();

    let payload: Value = serde_json::from_slice(&generic.payload().unwrap()).unwrap();

    assert_eq!(payload, json!({ "title": "Hi", "data": { "id": 1 } }));
    assert!(generic.as_generic().is_some() && generic.as_declarative().is_none());
    assert_eq!(declarative.options().content_type.as_deref(), Some("application/json"));
    assert_eq!(declarative.to_array().unwrap()["web_push"], 8030);

    for message in [generic, declarative] {
        let stored: Value = serde_json::to_value(&message).unwrap();
        let back: PushMessage = serde_json::from_value(stored).unwrap();

        assert_eq!(back, message);
    }
}
