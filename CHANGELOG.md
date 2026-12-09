# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/) (0.x releases may change the API between minor versions).

## [0.1.0] - 2026-12-09

First release, a Rust counterpart of the PHP package `laravel-notification-channels/webpush`.

### Added

- `WebPushClient`, a framework-independent Web Push client: `send` (one subscription) and `send_many` (bounded
  concurrency, one result per subscription in order). Headers `TTL`, `Urgency`, `Topic`, `Content-Encoding`,
  `Content-Type` and `Authorization`.
- Payload encryption with `aes128gcm` (RFC 8291, RFC 8188): ephemeral P-256 ECDH, HKDF-SHA256, AES-128-GCM, one
  4096-byte record and the PHP library's padding (`Padding::Automatic` to 2820 bytes, `None`, or a byte count).
  Verified against the RFC 8291 Appendix A vector. The legacy `aesgcm` coding is not supported; such subscriptions are
  sent as `aes128gcm`.
- VAPID (RFC 8292): `VapidKeys` (generate; load from base64url keys in the PHP and `web-push` format, or from a SEC1 or
  PKCS#8 PEM) and `Vapid` (ES256 JWT with `aud`, `exp` up to 24 hours and `sub`, reused per push service).
- `Subscription` with validated keys (base64url or standard base64, padded or not) and the browser's JSON form;
  `ContentEncoding`; `Options` and `Urgency`.
- `SendReport` with `is_success()`, `is_expired()` (404 and 410), `is_timeout()`, `reason()`, `response_body()` and
  `retry_after()`.
- `WebPushMessage` and `DeclarativeWebPushMessage` with the PHP methods and the same `toArray()` JSON, and
  `PushMessage`, which holds either.
- Cryptography with `ring` only, and a small DER reader for EC private keys.
- Laravel Rust integration behind the `laravel` feature: `WebPushServiceProvider`, the `webpush` config section
  (`VAPID_*` and `WEBPUSH_*` variables), the `push_subscriptions` migration and `PushSubscription` model, the
  `HasPushSubscriptions` trait, the `WebPush` notification channel (deletes expired subscriptions), the
  `WebPushNotificationSent` and `WebPushNotificationFailed` events and the `webpush:vapid` command. Database backends:
  `sqlite` (default), `postgres` and `mysql`.
