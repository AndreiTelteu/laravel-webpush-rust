//! Shared helpers: a fake browser that decrypts what the client sends, VAPID JWT checks and PEM
//! builders. Every key here is generated in the test or is a public RFC 8291 test vector.
#![allow(dead_code)]

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel_webpush::{Subscription, VapidKeys};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey as VerifyKey};
use serde_json::Value;
use wiremock::MockServer;

/// The RFC 8291 sender key pair, in the format the PHP package and `web-push` print.
pub const RFC_PUBLIC: &str = "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
pub const RFC_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";

pub fn b64(text: &str) -> Vec<u8> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();

    URL_SAFE_NO_PAD
        .decode(compact.trim_end_matches('='))
        .expect("base64url")
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A browser: a receiver key pair and an auth secret. It can decrypt one message, because `ring`
/// consumes an agreement key when it is used.
pub struct Browser {
    private: Option<EphemeralPrivateKey>,
    pub public: Vec<u8>,
    pub auth: [u8; 16],
}

impl Browser {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&ECDH_P256, &rng).expect("receiver key");
        let public = private.compute_public_key().expect("public key").as_ref().to_vec();
        let mut auth = [0_u8; 16];

        rng.fill(&mut auth).expect("auth secret");

        Self {
            private: Some(private),
            public,
            auth,
        }
    }

    pub fn p256dh(&self) -> String {
        b64url(&self.public)
    }

    pub fn auth_secret(&self) -> String {
        b64url(&self.auth)
    }

    pub fn subscription(&self, endpoint: &str) -> Subscription {
        Subscription::new(endpoint, &self.p256dh(), &self.auth_secret()).expect("a valid subscription")
    }

    /// Decrypt an `aes128gcm` body and return `(payload, padded plaintext length)`.
    pub fn decrypt(&mut self, body: &[u8]) -> (Vec<u8>, usize) {
        let salt: [u8; 16] = body[..16].try_into().expect("salt");
        let record_size = u32::from_be_bytes(body[16..20].try_into().expect("rs"));
        let id_length = usize::from(body[20]);
        let sender = body[21..21 + id_length].to_vec();
        let mut record = body[21 + id_length..].to_vec();

        assert_eq!(record_size, 4096, "record size");
        assert_eq!(id_length, 65, "the key id is the sender's uncompressed public key");
        assert!(record.len() <= 4096, "a single record");

        let private = self.private.take().expect("each browser decrypts once");
        let ecdh = agree_ephemeral(private, &UnparsedPublicKey::new(&ECDH_P256, &sender), <[u8]>::to_vec)
            .expect("ECDH with the sender key");

        let mut ikm = [0_u8; 32];
        Salt::new(HKDF_SHA256, &self.auth)
            .extract(&ecdh)
            .expand(&[b"WebPush: info\0", &self.public, &sender], Len(32))
            .unwrap()
            .fill(&mut ikm)
            .unwrap();

        let prk = Salt::new(HKDF_SHA256, &salt).extract(&ikm);
        let mut cek = [0_u8; 16];
        let mut nonce = [0_u8; 12];

        prk.expand(&[b"Content-Encoding: aes128gcm\0"], Len(16))
            .unwrap()
            .fill(&mut cek)
            .unwrap();
        prk.expand(&[b"Content-Encoding: nonce\0"], Len(12))
            .unwrap()
            .fill(&mut nonce)
            .unwrap();

        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).unwrap());
        let plaintext = key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut record)
            .expect("the body decrypts with the receiver key")
            .to_vec();
        let padded_length = plaintext.len();
        let end = plaintext.iter().rposition(|byte| *byte != 0).expect("a delimiter");

        assert_eq!(plaintext[end], 0x02, "the last record ends with the 0x02 delimiter");

        (plaintext[..end].to_vec(), padded_length)
    }
}

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Split a VAPID `Authorization` header into the JWT header, claims and `k`, and check the ES256
/// signature against `k`.
pub fn verify_vapid(authorization: &str) -> (Value, Value, String) {
    let rest = authorization.strip_prefix("vapid t=").expect("vapid scheme");
    let (jwt, key) = rest.split_once(", k=").expect("t= and k=");
    let parts: Vec<&str> = jwt.split('.').collect();

    assert_eq!(parts.len(), 3, "a JWT has three parts");

    let header: Value = serde_json::from_slice(&b64(parts[0])).expect("JSON header");
    let claims: Value = serde_json::from_slice(&b64(parts[1])).expect("JSON claims");
    let signature = b64(parts[2]);

    assert_eq!(signature.len(), 64, "ES256 signatures are r || s");

    VerifyKey::new(&ECDSA_P256_SHA256_FIXED, b64(key))
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("the ES256 signature verifies with k");

    (header, claims, key.to_owned())
}

/// The DER length bytes.
fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![u8::try_from(len).unwrap()]
    } else {
        vec![0x81, u8::try_from(len).unwrap()]
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length(value.len()));
    out.extend_from_slice(value);
    out
}

const P256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// A SEC1 `ECPrivateKey`, optionally with the curve and public key, as `openssl ecparam` writes it.
pub fn sec1_der(private: &[u8], public: Option<&[u8]>, with_curve: bool) -> Vec<u8> {
    let mut body = tlv(0x02, &[1]);
    body.extend(tlv(0x04, private));

    if with_curve {
        body.extend(tlv(0xA0, P256));
    }

    if let Some(public) = public {
        let mut bits = vec![0];
        bits.extend_from_slice(public);
        body.extend(tlv(0xA1, &tlv(0x03, &bits)));
    }

    tlv(0x30, &body)
}

/// A PKCS#8 `PrivateKeyInfo` wrapping a SEC1 key, as `openssl pkcs8 -topk8 -nocrypt` writes it.
pub fn pkcs8_der(private: &[u8], public: &[u8]) -> Vec<u8> {
    let mut algorithm = EC_PUBLIC_KEY.to_vec();
    algorithm.extend_from_slice(P256);

    let mut body = tlv(0x02, &[0]);
    body.extend(tlv(0x30, &algorithm));
    body.extend(tlv(0x04, &sec1_der(private, Some(public), false)));

    tlv(0x30, &body)
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();

    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// The RFC key pair as raw bytes.
pub fn rfc_pair() -> (Vec<u8>, Vec<u8>) {
    (b64(RFC_PUBLIC), b64(RFC_PRIVATE))
}

pub fn generated_keys() -> VapidKeys {
    VapidKeys::generate().expect("generate VAPID keys")
}

pub fn endpoint(server: &MockServer, name: &str) -> String {
    format!("{}/push/{name}", server.uri())
}
