//! Message encryption for Web Push (RFC 8291) with the `aes128gcm` content coding (RFC 8188).
//!
//! Each message uses a fresh ephemeral P-256 key and a random 16-byte salt. The body is one
//! record: the 86-byte header (salt, record size 4096, key id length 65, the ephemeral public key)
//! followed by the AES-128-GCM ciphertext of the padded payload.

use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The largest payload a push service must accept: one 4096-byte record minus the 16-byte tag and
/// the padding delimiter (`Encryption::MAX_PAYLOAD_LENGTH`).
pub const MAX_PAYLOAD_LENGTH: usize = 4078;

/// The padded size automatic padding uses, small enough for every push service
/// (`Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH`).
pub const MAX_COMPATIBILITY_PAYLOAD_LENGTH: usize = 2820;

/// The record size written in the header.
const RECORD_SIZE: u32 = 4096;

/// How the payload is padded before encryption, so its length does not leak its content
/// (`WEBPUSH_AUTOMATIC_PADDING`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Padding {
    /// Pad every payload to 2820 bytes, the PHP default (`true`).
    #[default]
    Automatic,
    /// Only the delimiter byte, no padding (`false`). Firefox for Android needed this with old
    /// endpoints.
    None,
    /// Pad every payload to this many bytes, at most 4078.
    Bytes(usize),
}

impl Padding {
    /// Parse the PHP config value: `true`, `false` or a byte count. Empty means `true`.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for anything else, or a count above 4078.
    pub fn parse(value: &str) -> Result<Self> {
        let padding = match value.trim().to_ascii_lowercase().as_str() {
            "" | "true" | "1" | "on" | "yes" => Self::Automatic,
            "false" | "0" | "off" | "no" => Self::None,
            number => Self::Bytes(number.parse().map_err(|_| {
                Error::Config(format!(
                    "WEBPUSH_AUTOMATIC_PADDING must be true, false or a byte count, not `{value}`"
                ))
            })?),
        };

        padding.validate()?;

        Ok(padding)
    }

    /// Check that a byte count fits one record.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] when the count is above [`MAX_PAYLOAD_LENGTH`].
    pub fn validate(self) -> Result<()> {
        match self {
            Self::Bytes(bytes) if bytes > MAX_PAYLOAD_LENGTH => Err(Error::Config(format!(
                "automatic padding is too large: {bytes} bytes, the maximum is {MAX_PAYLOAD_LENGTH} and \
                 {MAX_COMPATIBILITY_PAYLOAD_LENGTH} is recommended"
            ))),
            _ => Ok(()),
        }
    }

    /// The length the padded plaintext is brought to; `0` means no padding.
    #[must_use]
    pub fn target_length(self) -> usize {
        match self {
            Self::Automatic => MAX_COMPATIBILITY_PAYLOAD_LENGTH,
            Self::None => 0,
            Self::Bytes(bytes) => bytes,
        }
    }
}

impl std::str::FromStr for Padding {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// Append the `0x02` delimiter and zero bytes up to `target` (RFC 8188 section 2).
pub(crate) fn pad(payload: &[u8], target: usize) -> Vec<u8> {
    let mut plaintext = Vec::with_capacity(target.max(payload.len() + 1) + 16);

    plaintext.extend_from_slice(payload);
    plaintext.push(0x02);

    if plaintext.len() < target {
        plaintext.resize(target, 0);
    }

    plaintext
}

/// Encrypt a payload for one subscription and return the request body.
pub(crate) fn encrypt(
    payload: &[u8],
    ua_public: &[u8; 65],
    auth_secret: &[u8; 16],
    padding: Padding,
) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_LENGTH {
        return Err(Error::PayloadTooLarge {
            size: payload.len(),
            max: MAX_PAYLOAD_LENGTH,
        });
    }

    let failed = |what: &str| Error::Encryption(what.to_owned());
    let rng = SystemRandom::new();
    let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| failed("key generation failed"))?;
    let as_public = ephemeral
        .compute_public_key()
        .map_err(|_| failed("key generation failed"))?;
    let mut salt = [0_u8; 16];

    rng.fill(&mut salt).map_err(|_| failed("the random generator failed"))?;

    let plaintext = pad(payload, padding.target_length());

    agree_ephemeral(
        ephemeral,
        &UnparsedPublicKey::new(&ECDH_P256, ua_public),
        |ecdh_secret| {
            seal(
                &plaintext,
                ua_public,
                auth_secret,
                as_public.as_ref(),
                ecdh_secret,
                &salt,
            )
        },
    )
    .map_err(|_| failed("the subscription's p256dh key is not a valid P-256 point"))?
}

/// The key derivation and AES-128-GCM step of RFC 8291 section 3.4, given the ECDH secret of the
/// ephemeral key (`as_public`) and the subscription key (`ua_public`). `plaintext` is padded.
fn seal(
    plaintext: &[u8],
    ua_public: &[u8],
    auth_secret: &[u8],
    as_public: &[u8],
    ecdh_secret: &[u8],
    salt: &[u8; 16],
) -> Result<Vec<u8>> {
    let failed = || Error::Encryption("key derivation failed".to_owned());

    // IKM = HKDF(auth_secret, ecdh_secret, "WebPush: info" || 0x00 || ua_public || as_public, 32)
    let mut ikm = [0_u8; 32];
    Salt::new(HKDF_SHA256, auth_secret)
        .extract(ecdh_secret)
        .expand(&[b"WebPush: info\0", ua_public, as_public], Length(32))
        .and_then(|okm| okm.fill(&mut ikm))
        .map_err(|_| failed())?;

    let prk = Salt::new(HKDF_SHA256, salt).extract(&ikm);
    let mut cek = [0_u8; 16];
    let mut nonce = [0_u8; 12];

    prk.expand(&[b"Content-Encoding: aes128gcm\0"], Length(16))
        .and_then(|okm| okm.fill(&mut cek))
        .map_err(|_| failed())?;
    prk.expand(&[b"Content-Encoding: nonce\0"], Length(12))
        .and_then(|okm| okm.fill(&mut nonce))
        .map_err(|_| failed())?;

    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).map_err(|_| failed())?);
    let mut record = plaintext.to_vec();

    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut record)
        .map_err(|_| Error::Encryption("AES-128-GCM failed".to_owned()))?;

    let key_id_length = u8::try_from(as_public.len()).map_err(|_| failed())?;
    let mut body = Vec::with_capacity(16 + 4 + 1 + as_public.len() + record.len());

    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(key_id_length);
    body.extend_from_slice(as_public);
    body.extend_from_slice(&record);

    Ok(body)
}

/// An HKDF output length.
struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    use super::*;
    use crate::encoding::{decode_base64, encode_base64url};

    fn bytes(text: &str) -> Vec<u8> {
        decode_base64(text).expect("RFC test vector is base64url")
    }

    /// RFC 8291 Appendix A: the encrypted message must match the RFC byte for byte.
    ///
    /// `ring` creates ECDH keys only from its own random generator, so the fixed sender key cannot
    /// be loaded into an agreement. The test therefore checks the three inputs separately: the
    /// RFC's sender key pair is a valid P-256 pair (`ring` checks `as_public = as_private * G`),
    /// the shared secret is the RFC's `ecdh_secret` for that pair, and everything after the
    /// agreement (key derivation, nonce, padding, AES-128-GCM and the header) is this crate's code
    /// under test. `encrypt` only adds a fresh key, a random salt and the agreement around it.
    #[test]
    fn rfc_8291_appendix_a_vector() {
        let plaintext = bytes("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24");
        let as_public =
            bytes("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
        let as_private = bytes("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw");
        let ua_public =
            bytes("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
        let salt: [u8; 16] = bytes("DGv6ra1nlYgDCS1FRnbzlw").try_into().expect("16-byte salt");
        let auth_secret = bytes("BTBZMqHH6r4Tts7J_aSIgg");
        let ecdh_secret = bytes("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs");
        let expected = bytes(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml\
             mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT\
             pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        );

        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &as_private,
            &as_public,
            &SystemRandom::new(),
        )
        .expect("the RFC sender key pair is a valid P-256 pair");
        EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &bytes("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"),
            &ua_public,
            &SystemRandom::new(),
        )
        .expect("the RFC receiver key pair is a valid P-256 pair");

        // The RFC example uses no padding: only the 0x02 delimiter.
        let padded = pad(&plaintext, Padding::None.target_length());
        let body = seal(&padded, &ua_public, &auth_secret, &as_public, &ecdh_secret, &salt).expect("encrypt");

        assert_eq!(
            encode_base64url(&body[..86]),
            encode_base64url(&expected[..86]),
            "header"
        );
        assert_eq!(body, expected);
        assert_eq!(body.len(), 86 + plaintext.len() + 1 + 16);
    }

    #[test]
    fn padding_follows_the_php_library() {
        assert_eq!(pad(b"abc", 0), b"abc\x02");
        assert_eq!(pad(b"abc", 3), b"abc\x02");

        let padded = pad(b"abc", 10);

        assert_eq!(padded, b"abc\x02\0\0\0\0\0\0");
        assert_eq!(pad(b"", Padding::Automatic.target_length()).len(), 2820);
    }

    #[test]
    fn padding_values_parse_like_the_php_config() {
        assert_eq!(Padding::parse("true").ok(), Some(Padding::Automatic));
        assert_eq!(Padding::parse("").ok(), Some(Padding::Automatic));
        assert_eq!(Padding::parse("false").ok(), Some(Padding::None));
        assert_eq!(Padding::parse("0").ok(), Some(Padding::None));
        assert_eq!(Padding::parse(" 3052 ").ok(), Some(Padding::Bytes(3052)));
        assert!(Padding::parse("4079").is_err());
        assert!(Padding::parse("lots").is_err());
    }

    #[test]
    fn payloads_above_one_record_are_refused() {
        let error = encrypt(&[b'a'; 4079], &[4; 65], &[0; 16], Padding::None).expect_err("too large");

        assert!(matches!(error, Error::PayloadTooLarge { size: 4079, max: 4078 }));
    }

    #[test]
    fn an_invalid_point_is_an_encryption_error() {
        let error = encrypt(b"hi", &[4; 65], &[0; 16], Padding::None).expect_err("not on the curve");

        assert!(matches!(error, Error::Encryption(_)));
    }
}
