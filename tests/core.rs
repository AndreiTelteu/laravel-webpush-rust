//! The framework-independent core: VAPID keys, JWTs, subscriptions, encryption as a browser sees
//! it, request shape and send reports against a mock push service.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Browser, RFC_PRIVATE, RFC_PUBLIC, b64, b64url, endpoint, verify_vapid};
use laravel_webpush::{
    ClientConfig, ContentEncoding, Error, Options, Padding, SendReport, Subscription, Urgency, Vapid, VapidKeys,
    WebPushClient,
};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

// ---- VAPID keys ---------------------------------------------------------------------------------------------

#[test]
fn generated_keys_have_the_browser_format_and_load_back() {
    let keys = common::generated_keys();
    let public = keys.public_key();
    let private = keys.private_key();

    assert_eq!(b64(&public).len(), 65);
    assert_eq!(b64(&public)[0], 0x04);
    assert_eq!(b64(&private).len(), 32);
    assert!(!public.contains(['=', '+', '/']), "unpadded base64url");
    assert_eq!(keys.public_key_bytes().as_slice(), b64(&public).as_slice());

    let loaded = VapidKeys::from_base64(&public, &private).expect("load the generated keys");

    assert_eq!(loaded, keys);
    assert_ne!(common::generated_keys(), keys);
}

#[test]
fn keys_in_the_php_and_npm_format_load_in_every_base64_flavour() {
    let keys = VapidKeys::from_base64(RFC_PUBLIC, RFC_PRIVATE).expect("the RFC 8291 sender key pair");

    assert_eq!(keys.public_key(), RFC_PUBLIC);
    assert_eq!(keys.private_key(), RFC_PRIVATE);

    let standard = |text: &str| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(b64(text))
    };

    let padded = VapidKeys::from_base64(&standard(RFC_PUBLIC), &standard(RFC_PRIVATE)).expect("padded base64");

    assert_eq!(padded, keys);
}

#[test]
fn bad_keys_are_refused_with_a_reason() {
    let other = common::generated_keys();
    let error = |public: &str, private: &str| {
        VapidKeys::from_base64(public, private)
            .expect_err("refused")
            .to_string()
    };

    assert!(error("not base64!", RFC_PRIVATE).contains("public key is not base64url"));
    assert!(error(&b64url(&[4; 64]), RFC_PRIVATE).contains("65 bytes"));
    assert!(error(RFC_PUBLIC, &b64url(&[1; 31])).contains("32 bytes"));
    assert!(error(RFC_PUBLIC, &other.private_key()).contains("do not form a P-256 key pair"));

    let mut compressed = b64(RFC_PUBLIC);
    compressed[0] = 0x05;

    assert!(error(&b64url(&compressed), RFC_PRIVATE).contains("uncompressed"));
}

#[test]
fn pem_keys_load_in_sec1_and_pkcs8() {
    let (public, private) = common::rfc_pair();
    let expected = VapidKeys::from_base64(RFC_PUBLIC, RFC_PRIVATE).unwrap();

    let sec1 = common::pem("EC PRIVATE KEY", &common::sec1_der(&private, Some(&public), true));
    let with_parameters =
        format!("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{sec1}");
    let pkcs8 = common::pem("PRIVATE KEY", &common::pkcs8_der(&private, &public));

    assert_eq!(VapidKeys::from_pem(&sec1).expect("SEC1"), expected);
    assert_eq!(
        VapidKeys::from_pem(&with_parameters).expect("SEC1 after parameters"),
        expected
    );
    assert_eq!(VapidKeys::from_pem(&pkcs8).expect("PKCS#8"), expected);

    let file = std::env::temp_dir().join(format!("laravel-webpush-{}.pem", std::process::id()));
    std::fs::write(&file, &pkcs8).unwrap();
    let from_file = VapidKeys::from_pem_file(&file);
    std::fs::remove_file(&file).unwrap();

    assert_eq!(from_file.expect("PEM file"), expected);
}

#[test]
fn unusable_pem_keys_are_refused() {
    let (_, private) = common::rfc_pair();
    let without_public = common::pem("EC PRIVATE KEY", &common::sec1_der(&private, None, true));
    let encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    let legacy_encrypted =
        "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END EC PRIVATE KEY-----\n";

    let reason = |pem: &str| VapidKeys::from_pem(pem).expect_err("refused").to_string();

    assert!(reason(&without_public).contains("does not include its public key"));
    assert!(reason(encrypted).contains("encrypted"));
    assert!(reason(legacy_encrypted).contains("encrypted"));
    assert!(reason("hello").contains("no `EC PRIVATE KEY`"));
    assert!(
        VapidKeys::from_pem_file("/nonexistent/vapid.pem")
            .is_err_and(|error| error.to_string().contains("cannot read"))
    );
}

#[test]
fn debug_output_hides_the_private_key() {
    let keys = VapidKeys::from_base64(RFC_PUBLIC, RFC_PRIVATE).unwrap();
    let vapid = Vapid::new(keys.clone(), "mailto:ops@example.com").unwrap();

    for output in [format!("{keys:?}"), format!("{vapid:?}")] {
        assert!(!output.contains(RFC_PRIVATE));
        assert!(output.contains("redacted"));
    }
}

// ---- VAPID JWT ----------------------------------------------------------------------------------------------

#[test]
fn the_jwt_has_the_rfc_8292_shape_and_verifies() {
    let keys = common::generated_keys();
    let vapid = Vapid::new(keys.clone(), "mailto:ops@example.com").unwrap();
    let now = SystemTime::now();
    let header = vapid.authorization("https://push.example.net", now).unwrap();
    let (jwt_header, claims, k) = verify_vapid(&header);
    let issued = now.duration_since(UNIX_EPOCH).unwrap().as_secs();

    assert_eq!(jwt_header, json!({ "typ": "JWT", "alg": "ES256" }));
    assert_eq!(claims["aud"], "https://push.example.net");
    assert_eq!(claims["sub"], "mailto:ops@example.com");
    assert_eq!(claims["exp"].as_u64(), Some(issued + 12 * 3600));
    assert_eq!(k, keys.public_key());
}

#[test]
fn the_lifetime_is_at_most_24_hours() {
    let vapid = Vapid::new(common::generated_keys(), "https://example.com").unwrap();

    assert_eq!(vapid.expiration(), Duration::from_secs(12 * 3600));
    assert!(
        vapid
            .clone()
            .with_expiration(Duration::from_secs(24 * 3600 + 1))
            .is_err()
    );
    assert!(vapid.clone().with_expiration(Duration::ZERO).is_err());

    let short = vapid.with_expiration(Duration::from_secs(600)).unwrap();
    let now = SystemTime::now();
    let (_, claims, _) = verify_vapid(&short.authorization("https://a.example", now).unwrap());

    assert_eq!(
        claims["exp"].as_u64(),
        Some(now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 600)
    );
}

#[test]
fn the_subject_must_be_mailto_or_a_url() {
    let keys = common::generated_keys();

    assert!(Vapid::new(keys.clone(), "mailto:admin@example.com").is_ok());
    assert!(Vapid::new(keys.clone(), "https://example.com").is_ok());
    assert!(Vapid::new(keys.clone(), "").is_err());
    assert!(Vapid::new(keys.clone(), "admin@example.com").is_err());
    assert!(Vapid::new(keys, "mailto:").is_err());
}

// ---- subscriptions ------------------------------------------------------------------------------------------

#[test]
fn subscription_keys_accept_padded_unpadded_and_standard_base64() {
    let browser = Browser::new();
    let standard = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let padded = |text: String| {
        let padding = (4 - text.len() % 4) % 4;
        format!("{text}{}", "=".repeat(padding))
    };

    let expected = browser.subscription("https://push.example.net/abc");

    for (p256dh, auth) in [
        (browser.p256dh(), browser.auth_secret()),
        (padded(browser.p256dh()), padded(browser.auth_secret())),
        (standard(&browser.public), standard(&browser.auth)),
    ] {
        let subscription = Subscription::new("https://push.example.net/abc", &p256dh, &auth).unwrap();

        assert_eq!(subscription, expected);
        assert_eq!(subscription.p256dh().unwrap().as_slice(), browser.public.as_slice());
        assert_eq!(subscription.auth().unwrap(), &browser.auth);
    }

    assert_eq!(expected.content_encoding(), ContentEncoding::Aes128Gcm);
    assert_eq!(expected.audience(), "https://push.example.net");
    assert!(!format!("{expected:?}").contains(&browser.auth_secret()));
}

#[test]
fn the_endpoint_error_names_both_accepted_schemes() {
    let browser = Browser::new();
    let error = Subscription::new("ftp://push.example.net/x", &browser.p256dh(), &browser.auth_secret()).unwrap_err();

    assert!(error.to_string().contains("must be an http: or https: URL"));
    assert!(Subscription::new("http://127.0.0.1/x", &browser.p256dh(), &browser.auth_secret()).is_ok());
}

#[test]
fn invalid_subscriptions_are_refused() {
    let browser = Browser::new();
    let p256dh = browser.p256dh();
    let auth = browser.auth_secret();
    let refused = |endpoint: &str, p256dh: &str, auth: &str| {
        matches!(Subscription::new(endpoint, p256dh, auth), Err(Error::Subscription(_)))
    };

    assert!(refused("not a url", &p256dh, &auth));
    assert!(refused("ftp://push.example.net/x", &p256dh, &auth));
    assert!(refused("https://push.example.net/x", &b64url(&[4; 64]), &auth));
    assert!(refused("https://push.example.net/x", &p256dh, &b64url(&[1; 15])));
    assert!(matches!(
        Subscription::from_parts("https://push.example.net/x", Some(&p256dh), None, None),
        Err(Error::Subscription(_))
    ));
    assert!(matches!(
        Subscription::from_parts(
            "https://push.example.net/x",
            Some(&p256dh),
            Some(&auth),
            Some("aesgcm2")
        ),
        Err(Error::UnsupportedContentEncoding(_))
    ));
    assert!(
        !Subscription::without_keys("https://push.example.net/x")
            .unwrap()
            .has_keys()
    );
}

#[test]
fn the_browser_json_is_read_and_written() {
    let browser = Browser::new();
    let json = json!({
        "endpoint": "https://fcm.googleapis.com/fcm/send/abc",
        "expirationTime": null,
        "keys": { "p256dh": browser.p256dh(), "auth": browser.auth_secret() },
    })
    .to_string();

    let subscription = Subscription::from_json(&json).unwrap();

    assert_eq!(subscription.endpoint(), "https://fcm.googleapis.com/fcm/send/abc");
    assert_eq!(
        serde_json::to_value(&subscription).unwrap(),
        json!({
            "endpoint": "https://fcm.googleapis.com/fcm/send/abc",
            "keys": { "p256dh": browser.p256dh(), "auth": browser.auth_secret() },
            "contentEncoding": "aes128gcm",
        })
    );

    let back: Subscription = serde_json::from_value(serde_json::to_value(&subscription).unwrap()).unwrap();

    assert_eq!(back, subscription);
    assert!(
        Subscription::from_json(r#"{"endpoint":"https://x.example/1","keys":{"p256dh":"AA","auth":"AA"}}"#).is_err()
    );
}

#[test]
fn content_encodings_parse() {
    assert_eq!(ContentEncoding::parse("").unwrap(), ContentEncoding::Aes128Gcm);
    assert_eq!(ContentEncoding::parse("AES128GCM").unwrap(), ContentEncoding::Aes128Gcm);
    assert_eq!(ContentEncoding::parse("aesgcm").unwrap(), ContentEncoding::AesGcm);
    assert_eq!(ContentEncoding::AesGcm.wire_name(), "aes128gcm");
    assert!(ContentEncoding::parse("gzip").is_err());
}

// ---- client -------------------------------------------------------------------------------------------------

fn client_with(config: ClientConfig) -> WebPushClient {
    WebPushClient::new(config).expect("build the client")
}

fn vapid() -> Vapid {
    Vapid::new(common::generated_keys(), "mailto:ops@example.com").unwrap()
}

async fn requests(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.unwrap_or_default()
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.get(name).and_then(|value| value.to_str().ok())
}

async fn mount(server: &MockServer, route: &str, response: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(route))
        .respond_with(response)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_send_posts_an_encrypted_body_with_the_web_push_headers() {
    let server = MockServer::start().await;
    mount(&server, "/push/one", ResponseTemplate::new(201)).await;

    let vapid = vapid();
    let client = client_with(ClientConfig::new(vapid.clone()));
    let mut browser = Browser::new();
    let subscription = browser.subscription(&endpoint(&server, "one"));
    let payload = br#"{"title":"Approved!"}"#;

    let report = client.send(&subscription, payload, &Options::new()).await.unwrap();

    assert!(report.is_success());
    assert_eq!(report.status(), Some(201));
    assert_eq!(report.reason(), "OK");
    assert_eq!(report.endpoint(), subscription.endpoint());

    let sent = requests(&server).await;
    let request = &sent[0];

    assert_eq!(request.method.as_str(), "POST");
    assert_eq!(header(request, "ttl"), Some("2419200"));
    assert_eq!(header(request, "content-encoding"), Some("aes128gcm"));
    assert_eq!(header(request, "content-type"), Some("application/octet-stream"));
    assert_eq!(
        header(request, "content-length"),
        Some(request.body.len().to_string().as_str())
    );
    assert!(header(request, "urgency").is_none());
    assert!(header(request, "topic").is_none());

    let (_, claims, k) = verify_vapid(header(request, "authorization").expect("VAPID header"));

    assert_eq!(claims["aud"], server.uri(), "the origin of the endpoint, with its port");
    assert_eq!(claims["sub"], "mailto:ops@example.com");
    assert_eq!(k, vapid.keys().public_key());

    let (plaintext, padded) = browser.decrypt(&request.body);

    assert_eq!(plaintext, payload);
    assert_eq!(padded, 2820, "automatic padding");
    assert_eq!(request.body.len(), 86 + 2820 + 16);
}

#[tokio::test]
async fn options_become_headers_and_padding_can_be_turned_off() {
    let server = MockServer::start().await;
    mount(&server, "/push/one", ResponseTemplate::new(201)).await;

    let client = client_with(
        ClientConfig::new(vapid())
            .padding(Padding::None)
            .ttl(600)
            .urgency(Urgency::Low),
    );
    let mut browser = Browser::new();
    let options = Options::new()
        .ttl(60)
        .urgency(Urgency::High)
        .topic("news")
        .content_type("application/json");

    client
        .send(&browser.subscription(&endpoint(&server, "one")), b"hello", &options)
        .await
        .unwrap();
    client
        .send(
            &Browser::new().subscription(&endpoint(&server, "one")),
            b"hello",
            &Options::new(),
        )
        .await
        .unwrap();

    let sent = requests(&server).await;

    assert_eq!(header(&sent[0], "ttl"), Some("60"));
    assert_eq!(header(&sent[0], "urgency"), Some("high"));
    assert_eq!(header(&sent[0], "topic"), Some("news"));
    assert_eq!(header(&sent[0], "content-type"), Some("application/json"));
    assert_eq!(header(&sent[1], "ttl"), Some("600"), "the client default");
    assert_eq!(header(&sent[1], "urgency"), Some("low"), "the client default");

    let (plaintext, padded) = browser.decrypt(&sent[0].body);

    assert_eq!(plaintext, b"hello");
    assert_eq!(padded, 6, "only the delimiter");

    let authorizations: Vec<_> = sent.iter().map(|request| header(request, "authorization")).collect();

    assert_eq!(authorizations[0], authorizations[1], "the JWT is reused per origin");
}

#[tokio::test]
async fn a_byte_count_pads_to_that_length() {
    let server = MockServer::start().await;
    mount(&server, "/push/one", ResponseTemplate::new(201)).await;

    let client = client_with(ClientConfig::new(vapid()).padding(Padding::Bytes(100)));
    let mut browser = Browser::new();

    client
        .send(
            &browser.subscription(&endpoint(&server, "one")),
            b"abc",
            &Options::new(),
        )
        .await
        .unwrap();

    let (plaintext, padded) = browser.decrypt(&requests(&server).await[0].body);

    assert_eq!(plaintext, b"abc");
    assert_eq!(padded, 100);
}

#[tokio::test]
async fn an_aesgcm_subscription_is_sent_as_aes128gcm() {
    let server = MockServer::start().await;
    mount(&server, "/push/legacy", ResponseTemplate::new(201)).await;

    let client = client_with(ClientConfig::new(vapid()));
    let mut browser = Browser::new();
    let subscription = browser
        .subscription(&endpoint(&server, "legacy"))
        .with_content_encoding(ContentEncoding::AesGcm);

    client.send(&subscription, b"legacy", &Options::new()).await.unwrap();

    let sent = requests(&server).await;

    assert_eq!(header(&sent[0], "content-encoding"), Some("aes128gcm"));
    assert!(header(&sent[0], "crypto-key").is_none());
    assert_eq!(browser.decrypt(&sent[0].body).0, b"legacy");
}

#[tokio::test]
async fn an_empty_payload_or_a_keyless_subscription_sends_no_body() {
    let server = MockServer::start().await;
    mount(&server, "/push/one", ResponseTemplate::new(201)).await;

    let client = client_with(ClientConfig::default());
    let keyless = Subscription::without_keys(endpoint(&server, "one")).unwrap();

    client.send(&keyless, b"ignored", &Options::new()).await.unwrap();
    client
        .send(
            &Browser::new().subscription(&endpoint(&server, "one")),
            b"",
            &Options::new(),
        )
        .await
        .unwrap();

    for request in requests(&server).await {
        assert!(request.body.is_empty());
        assert_eq!(header(&request, "content-length"), Some("0"));
        assert!(header(&request, "content-encoding").is_none());
        assert!(header(&request, "authorization").is_none(), "no VAPID configured");
        assert_eq!(header(&request, "ttl"), Some("2419200"));
    }
}

#[tokio::test]
async fn reports_describe_every_answer() {
    let server = MockServer::start().await;

    mount(&server, "/push/created", ResponseTemplate::new(201)).await;
    mount(&server, "/push/missing", ResponseTemplate::new(404)).await;
    mount(
        &server,
        "/push/gone",
        ResponseTemplate::new(410).set_body_string("push subscription has unsubscribed or expired."),
    )
    .await;
    mount(
        &server,
        "/push/large",
        ResponseTemplate::new(413).set_body_string("x".repeat(800)),
    )
    .await;
    mount(
        &server,
        "/push/busy",
        ResponseTemplate::new(429).insert_header("Retry-After", "30"),
    )
    .await;
    mount(&server, "/push/broken", ResponseTemplate::new(500)).await;

    let client = client_with(ClientConfig::new(vapid()));
    let report = |name: &'static str| {
        let client = &client;
        let server = &server;

        async move {
            client
                .send(
                    &Browser::new().subscription(&endpoint(server, name)),
                    b"{}",
                    &Options::new(),
                )
                .await
                .unwrap()
        }
    };

    let created = report("created").await;
    assert!(created.is_success() && !created.is_expired());

    for name in ["missing", "gone"] {
        let expired = report(name).await;

        assert!(expired.is_failure() && expired.is_expired(), "{name}");
    }

    let gone = report("gone").await;
    assert_eq!(gone.reason(), "Gone");
    assert_eq!(
        gone.response_body(),
        Some("push subscription has unsubscribed or expired.")
    );

    let large = report("large").await;
    assert!(large.is_failure() && !large.is_expired());
    assert_eq!(large.status(), Some(413));
    assert_eq!(large.reason(), "Payload Too Large");
    assert_eq!(large.response_body().map(str::len), Some(500));

    let busy = report("busy").await;
    assert_eq!(busy.status(), Some(429));
    assert_eq!(busy.retry_after(), Some(Duration::from_secs(30)));

    let broken = report("broken").await;
    assert!(broken.is_failure() && !broken.is_expired() && !broken.is_timeout());
    assert_eq!(broken.reason(), "Internal Server Error");
}

#[tokio::test]
async fn a_timeout_is_a_failed_report() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/push/slow",
        ResponseTemplate::new(201).set_delay(Duration::from_secs(2)),
    )
    .await;

    let client =
        client_with(ClientConfig::new(vapid()).timeouts(Duration::from_millis(200), Duration::from_millis(200)));
    let report = client
        .send(
            &Browser::new().subscription(&endpoint(&server, "slow")),
            b"{}",
            &Options::new(),
        )
        .await
        .unwrap();

    assert!(report.is_failure());
    assert!(report.is_timeout());
    assert_eq!(report.status(), None);
    assert!(!report.is_expired());

    let refused = SendReport::from_transport_error("https://x.example/1", "connection refused", false);
    assert!(refused.is_failure() && !refused.is_timeout());
}

#[tokio::test]
async fn send_many_reports_every_subscription_in_order() {
    let server = MockServer::start().await;

    mount(&server, "/push/a", ResponseTemplate::new(201)).await;
    mount(&server, "/push/b", ResponseTemplate::new(410)).await;
    mount(&server, "/push/c", ResponseTemplate::new(201)).await;

    let client = client_with(ClientConfig::new(vapid()).max_concurrency(2));
    let mut browsers: Vec<Browser> = (0..3).map(|_| Browser::new()).collect();
    let subscriptions: Vec<Subscription> = ["a", "b", "c"]
        .iter()
        .zip(&browsers)
        .map(|(name, browser)| browser.subscription(&endpoint(&server, name)))
        .collect();

    let results = client.send_many(&subscriptions, b"to everyone", &Options::new()).await;
    let reports: Vec<SendReport> = results.into_iter().map(Result::unwrap).collect();

    assert_eq!(
        reports.iter().map(SendReport::endpoint).collect::<Vec<_>>(),
        subscriptions.iter().map(Subscription::endpoint).collect::<Vec<_>>()
    );
    assert_eq!(
        reports.iter().map(SendReport::is_success).collect::<Vec<_>>(),
        [true, false, true]
    );
    assert!(reports[1].is_expired());

    for request in requests(&server).await {
        let index = ["/push/a", "/push/b", "/push/c"]
            .iter()
            .position(|route| *route == request.url.path())
            .unwrap();

        assert_eq!(browsers[index].decrypt(&request.body).0, b"to everyone");
    }
}

#[tokio::test]
async fn requests_that_cannot_be_built_are_errors() {
    let server = MockServer::start().await;
    let client = client_with(ClientConfig::new(vapid()));
    let subscription = Browser::new().subscription(&endpoint(&server, "x"));

    assert!(matches!(
        client.send(&subscription, &[b'a'; 4079], &Options::new()).await,
        Err(Error::PayloadTooLarge { size: 4079, max: 4078 })
    ));
    assert!(matches!(
        client
            .send(&subscription, b"{}", &Options::new().topic("not a topic!"))
            .await,
        Err(Error::Options(_))
    ));
    assert!(client.send(&subscription, &[b'a'; 4078], &Options::new()).await.is_ok());
    assert!(WebPushClient::new(ClientConfig::default().padding(Padding::Bytes(5000))).is_err());
}
