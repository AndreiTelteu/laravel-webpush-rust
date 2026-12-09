//! Base64 helpers, a minimal DER reader and PEM unwrapping for EC private keys.
//!
//! The crate reads keys in the formats browsers, the PHP package and OpenSSL produce without an
//! ASN.1 dependency: only the handful of DER structures of an EC private key are understood.

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const LENIENT: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
const URL_SAFE_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);
const STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);

/// `id-ecPublicKey` (1.2.840.10045.2.1).
const EC_PUBLIC_KEY_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7).
const P256_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Decode base64url or standard base64, with or without padding. Whitespace is ignored.
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|character| !character.is_whitespace()).collect();

    if compact.contains(['+', '/']) {
        STANDARD_LENIENT.decode(compact).ok()
    } else {
        URL_SAFE_LENIENT.decode(compact).ok()
    }
}

/// Encode as unpadded base64url, the encoding of Web Push keys.
pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A P-256 private scalar and, when the key carries it, the uncompressed public point.
#[derive(Debug)]
pub(crate) struct EcPrivateKey {
    pub(crate) private: [u8; 32],
    pub(crate) public: Option<Vec<u8>>,
}

/// Read the first EC private key of a PEM text: `EC PRIVATE KEY` (SEC1, RFC 5915) or
/// `PRIVATE KEY` (PKCS#8, RFC 5208). Other blocks, such as `EC PARAMETERS`, are skipped.
pub(crate) fn ec_private_key_from_pem(pem: &str) -> Result<EcPrivateKey, String> {
    let mut lines = pem.lines().map(str::trim);

    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        else {
            continue;
        };

        let end = format!("-----END {label}-----");
        let mut body = String::new();
        let mut closed = false;

        for line in lines.by_ref() {
            if line == end {
                closed = true;
                break;
            }

            if line.contains(':') {
                return Err("encrypted PEM keys are not supported; export the key without a passphrase".to_owned());
            }

            body.push_str(line);
        }

        if !closed {
            return Err(format!("the PEM block `{label}` is not closed"));
        }

        match label {
            "EC PRIVATE KEY" | "PRIVATE KEY" => {
                let der = STANDARD_LENIENT
                    .decode(body)
                    .map_err(|_| format!("the PEM block `{label}` is not valid base64"))?;

                return if label == "PRIVATE KEY" {
                    ec_private_key_from_pkcs8(&der)
                } else {
                    ec_private_key_from_sec1(&der, None)
                };
            }
            "ENCRYPTED PRIVATE KEY" => {
                return Err("encrypted PEM keys are not supported; export the key without a passphrase".to_owned());
            }
            _ => {}
        }
    }

    Err("no `EC PRIVATE KEY` or `PRIVATE KEY` block found".to_owned())
}

/// Read a PKCS#8 `PrivateKeyInfo` (v1 or v2) that wraps a P-256 SEC1 key.
pub(crate) fn ec_private_key_from_pkcs8(der: &[u8]) -> Result<EcPrivateKey, String> {
    let malformed = || "malformed PKCS#8 key".to_owned();
    let mut outer = Reader::new(der);
    let mut info = Reader::new(outer.expect(TAG_SEQUENCE).ok_or_else(malformed)?);

    info.expect(TAG_INTEGER).ok_or_else(malformed)?;

    let mut algorithm = Reader::new(info.expect(TAG_SEQUENCE).ok_or_else(malformed)?);

    if algorithm.expect(TAG_OID).ok_or_else(malformed)? != EC_PUBLIC_KEY_OID {
        return Err("the PKCS#8 key is not an EC key".to_owned());
    }

    let curve = algorithm.expect(TAG_OID);
    let sec1 = info.expect(TAG_OCTET_STRING).ok_or_else(malformed)?;

    ec_private_key_from_sec1(sec1, curve)
}

/// Read a SEC1 `ECPrivateKey`. `curve` is the curve named by an enclosing PKCS#8 structure.
pub(crate) fn ec_private_key_from_sec1(der: &[u8], curve: Option<&[u8]>) -> Result<EcPrivateKey, String> {
    let malformed = || "malformed EC private key".to_owned();
    let mut outer = Reader::new(der);
    let mut key = Reader::new(outer.expect(TAG_SEQUENCE).ok_or_else(malformed)?);

    if key.expect(TAG_INTEGER).ok_or_else(malformed)? != [1] {
        return Err("unsupported EC private key version".to_owned());
    }

    let scalar = key.expect(TAG_OCTET_STRING).ok_or_else(malformed)?;
    let mut curve = curve.map(<[u8]>::to_vec);
    let mut public = None;

    while let Some((tag, value)) = key.next() {
        match tag {
            // [0] ECParameters: a named curve.
            0xA0 => curve = Some(Reader::new(value).expect(TAG_OID).ok_or_else(malformed)?.to_vec()),
            // [1] publicKey BIT STRING, without unused bits.
            0xA1 => {
                let bits = Reader::new(value).expect(TAG_BIT_STRING).ok_or_else(malformed)?;
                let (unused, point) = bits.split_first().ok_or_else(malformed)?;

                if *unused != 0 {
                    return Err(malformed());
                }

                public = Some(point.to_vec());
            }
            _ => {}
        }
    }

    if curve.as_deref().is_some_and(|oid| oid != P256_OID) {
        return Err("the key is not on the P-256 curve (prime256v1)".to_owned());
    }

    if scalar.is_empty() || scalar.len() > 32 {
        return Err("the private key is not a P-256 scalar".to_owned());
    }

    let mut private = [0_u8; 32];
    private[32 - scalar.len()..].copy_from_slice(scalar);

    Ok(EcPrivateKey { private, public })
}

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// Walks the DER elements of one level.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// The next element as `(tag, value)`, or `None` at the end or on malformed input.
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.data.split_first()?;
        let (&first, rest) = rest.split_first()?;

        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7F);

            if count == 0 || count > 4 || rest.len() < count {
                return None;
            }

            let length = rest[..count]
                .iter()
                .fold(0_usize, |length, byte| (length << 8) | usize::from(*byte));

            (length, &rest[count..])
        };

        if rest.len() < length {
            return None;
        }

        let (value, rest) = rest.split_at(length);
        self.data = rest;

        Some((tag, value))
    }

    /// The value of the next element when it has the tag `tag`.
    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next().filter(|(found, _)| *found == tag).map(|(_, value)| value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_accepts_every_common_form() {
        let bytes = [0xFB_u8, 0xFF, 0xBF, 0x01];

        for text in ["-_-_AQ", "-_-_AQ==", "+/+/AQ", "+/+/AQ==", " -_-_\nAQ "] {
            assert_eq!(decode_base64(text).as_deref(), Some(&bytes[..]), "{text}");
        }

        assert!(decode_base64("-_+/").is_none());
        assert_eq!(encode_base64url(&bytes), "-_-_AQ");
    }

    #[test]
    fn long_form_lengths_are_read() {
        let mut der = vec![0x04, 0x81, 0x80];
        der.extend([7_u8; 0x80]);

        let mut reader = Reader::new(&der);

        assert_eq!(reader.expect(TAG_OCTET_STRING).map(<[u8]>::len), Some(0x80));
        assert!(reader.next().is_none());
        assert!(Reader::new(&[0x04, 0x05, 1]).next().is_none());
    }

    #[test]
    fn short_scalars_are_left_padded() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x04, 0x01, 0x09];
        let key = ec_private_key_from_sec1(&der, None).expect("a key");

        assert_eq!(key.private[31], 9);
        assert!(key.private[..31].iter().all(|byte| *byte == 0));
        assert!(key.public.is_none());
    }

    #[test]
    fn other_curves_are_refused() {
        // secp384r1 (1.3.132.0.34) as the named curve.
        let der = [
            0x30, 0x0F, 0x02, 0x01, 0x01, 0x04, 0x01, 0x09, 0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22,
        ];

        assert!(ec_private_key_from_sec1(&der, None).is_err_and(|error| error.contains("P-256")));
        assert!(ec_private_key_from_sec1(&der, Some(P256_OID)).is_err());
    }
}
