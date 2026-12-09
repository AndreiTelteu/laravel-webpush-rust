//! VAPID (RFC 8292): the application server's P-256 key pair and the signed JWT that identifies it
//! to push services.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use crate::encoding::{
    EcPrivateKey, decode_base64, ec_private_key_from_pem, ec_private_key_from_pkcs8, encode_base64url,
};
use crate::error::{Error, Result};

/// The default lifetime of a VAPID JWT, 12 hours, as the PHP library uses.
pub const DEFAULT_EXPIRATION: Duration = Duration::from_secs(12 * 60 * 60);

/// The longest lifetime RFC 8292 allows for a VAPID JWT, 24 hours.
pub const MAX_EXPIRATION: Duration = Duration::from_secs(24 * 60 * 60);

/// The application server's VAPID key pair: a P-256 public point and private scalar.
///
/// The text form is the one the PHP package, `web-push generate-vapid-keys` and browsers use:
/// unpadded base64url of the 65-byte uncompressed public key and of the 32-byte private scalar.
/// Generate keys once and keep them: every subscription is bound to the public key.
///
/// The private key is redacted from `Debug` output.
#[derive(Clone)]
pub struct VapidKeys {
    public: [u8; 65],
    private: [u8; 32],
    pair: Arc<EcdsaKeyPair>,
}

impl fmt::Debug for VapidKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidKeys")
            .field("public_key", &self.public_key())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl PartialEq for VapidKeys {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public && self.private == other.private
    }
}

impl Eq for VapidKeys {}

impl VapidKeys {
    /// Generate a new random key pair (`VAPID::createVapidKeys()`).
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when the system random generator fails.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| Error::Vapid("could not generate a P-256 key pair".to_owned()))?;
        let key = ec_private_key_from_pkcs8(document.as_ref()).map_err(Error::Vapid)?;

        Self::from_ec_key(key)
    }

    /// Load the key pair from its text form (`VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY`).
    ///
    /// Both values may be base64url or standard base64, with or without padding.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when a value is not base64, the public key is not 65 bytes, the private
    /// key is not 32 bytes, or the two do not belong together.
    pub fn from_base64(public_key: &str, private_key: &str) -> Result<Self> {
        let public =
            decode_base64(public_key).ok_or_else(|| Error::Vapid("the public key is not base64url".to_owned()))?;
        let private =
            decode_base64(private_key).ok_or_else(|| Error::Vapid("the private key is not base64url".to_owned()))?;

        if public.len() != 65 {
            return Err(Error::Vapid(format!(
                "the public key should be 65 bytes long when decoded, it is {}",
                public.len()
            )));
        }

        let private: [u8; 32] = private.as_slice().try_into().map_err(|_| {
            Error::Vapid(format!(
                "the private key should be 32 bytes long when decoded, it is {}",
                private.len()
            ))
        })?;

        Self::from_ec_key(EcPrivateKey {
            private,
            public: Some(public),
        })
    }

    /// Load the key pair from a PEM text: an `EC PRIVATE KEY` (SEC1) or `PRIVATE KEY` (PKCS#8)
    /// block on the P-256 curve, as `openssl ecparam -name prime256v1 -genkey` writes it. The key
    /// must include its public point, which OpenSSL always writes.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when no usable unencrypted P-256 private key is found.
    pub fn from_pem(pem: &str) -> Result<Self> {
        Self::from_ec_key(ec_private_key_from_pem(pem).map_err(Error::Vapid)?)
    }

    /// Load the key pair from a PEM file (`VAPID_PEM_FILE`). See [`from_pem`](Self::from_pem).
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when the file cannot be read or holds no usable key.
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let pem = std::fs::read_to_string(path)
            .map_err(|error| Error::Vapid(format!("cannot read the PEM file {}: {error}", path.display())))?;

        Self::from_pem(&pem)
    }

    fn from_ec_key(key: EcPrivateKey) -> Result<Self> {
        let public = key
            .public
            .ok_or_else(|| Error::Vapid("the private key does not include its public key".to_owned()))?;
        let public: [u8; 65] = public
            .as_slice()
            .try_into()
            .ok()
            .filter(|point: &[u8; 65]| point[0] == 0x04)
            .ok_or_else(|| Error::Vapid("the public key is not an uncompressed P-256 point".to_owned()))?;
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &key.private,
            &public,
            &SystemRandom::new(),
        )
        .map_err(|error| {
            Error::Vapid(format!(
                "the public and private keys do not form a P-256 key pair ({error})"
            ))
        })?;

        Ok(Self {
            public,
            private: key.private,
            pair: Arc::new(pair),
        })
    }

    /// The public key as unpadded base64url: `VAPID_PUBLIC_KEY`, and the `applicationServerKey`
    /// the browser subscribes with.
    #[must_use]
    pub fn public_key(&self) -> String {
        encode_base64url(&self.public)
    }

    /// The private scalar as unpadded base64url: `VAPID_PRIVATE_KEY`. Keep it secret.
    #[must_use]
    pub fn private_key(&self) -> String {
        encode_base64url(&self.private)
    }

    /// The 65-byte uncompressed public point.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8; 65] {
        &self.public
    }

    /// Sign `message` with ES256 and return the 64-byte `r || s` signature JWS uses.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        debug_assert_eq!(self.pair.public_key().as_ref(), &self.public[..]);

        self.pair
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| Error::Vapid("signing the VAPID JWT failed".to_owned()))
    }
}

/// The VAPID settings of a client: the key pair, the contact `sub`ject and the JWT lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vapid {
    keys: VapidKeys,
    subject: String,
    expiration: Duration,
}

impl Vapid {
    /// VAPID with a key pair and a subject: a `mailto:` address or an `https:` URL of the
    /// application. Safari refuses a missing or invalid subject.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when the subject is not a `mailto:`, `https:` or `http:` URI.
    pub fn new(keys: VapidKeys, subject: impl Into<String>) -> Result<Self> {
        let subject = subject.into().trim().to_owned();
        let scheme_ok = ["mailto:", "https://", "http://"].iter().any(|scheme| {
            subject.len() > scheme.len()
                && subject
                    .get(..scheme.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        });

        if !scheme_ok {
            return Err(Error::Vapid(
                "the subject must be a mailto: address or an http: or https: URL (set VAPID_SUBJECT or APP_URL)"
                    .to_owned(),
            ));
        }

        Ok(Self {
            keys,
            subject,
            expiration: DEFAULT_EXPIRATION,
        })
    }

    /// Set how long each JWT is valid. The default is 12 hours.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when the lifetime is zero or longer than 24 hours (RFC 8292).
    pub fn with_expiration(mut self, expiration: Duration) -> Result<Self> {
        if expiration.is_zero() || expiration > MAX_EXPIRATION {
            return Err(Error::Vapid(
                "the JWT lifetime must be more than zero and at most 24 hours".to_owned(),
            ));
        }

        self.expiration = expiration;

        Ok(self)
    }

    /// The key pair.
    #[must_use]
    pub fn keys(&self) -> &VapidKeys {
        &self.keys
    }

    /// The `sub` claim.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The lifetime of each JWT.
    #[must_use]
    pub fn expiration(&self) -> Duration {
        self.expiration
    }

    /// A signed ES256 JWT for `audience` (the origin of a push endpoint), valid from `now` for
    /// the configured lifetime. The header is `{"typ":"JWT","alg":"ES256"}` and the claims are
    /// `aud`, `exp` and `sub`.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when signing fails.
    pub fn jwt(&self, audience: &str, now: SystemTime) -> Result<String> {
        let issued = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let expires = (issued + self.expiration).as_secs();
        let header = encode_base64url(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = format!(
            r#"{{"aud":{},"exp":{expires},"sub":{}}}"#,
            json_string(audience),
            json_string(&self.subject)
        );
        let input = format!("{header}.{}", encode_base64url(claims.as_bytes()));
        let signature = self.keys.sign(input.as_bytes())?;

        Ok(format!("{input}.{}", encode_base64url(&signature)))
    }

    /// The `Authorization` header value for `audience`: `vapid t=<jwt>, k=<public key>`.
    ///
    /// # Errors
    ///
    /// [`Error::Vapid`] when signing fails.
    pub fn authorization(&self, audience: &str, now: SystemTime) -> Result<String> {
        Ok(format!(
            "vapid t={}, k={}",
            self.jwt(audience, now)?,
            self.keys.public_key()
        ))
    }
}

fn json_string(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}
