//! HPKE sealing, opening, and PKCS#8 PEM serialization for `authsu` secrets.
//!
//! This module implements the client side of `authsu`'s `internal/seal` package:
//! - Scheme: HPKE (RFC 9180) base mode with `DHKEM(X25519, HKDF-SHA256)`,
//!   `HKDF-SHA256`, and `AES-128-GCM`.
//! - Domain separation info: `"authsu secret v1"`.
//! - Recipient wire format: unpadded base64url of `[0x01] || 32-byte X25519 public key`
//!   (33 raw bytes, 44 ASCII characters).
//! - Sealed secret wire format: unpadded base64url of
//!   `[0x01] || 32-byte encapsulated ephemeral public key || ciphertext || 16-byte AEAD tag`.
//! - Private key storage format: standard RFC 8410 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hpke::aead::AesGcm128;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

/// Suite byte identifying `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-128-GCM`.
pub const SUITE_X25519: u8 = 1;

/// Length in bytes of an X25519 public or private key.
pub const KEY_LEN: usize = 32;

/// Length in bytes of a raw recipient (`SUITE_X25519` + 32-byte public key).
pub const RECIPIENT_LEN: usize = 1 + KEY_LEN;

/// Length in bytes of the AES-128-GCM authentication tag.
pub const AUTH_TAG_LEN: usize = 16;

/// Minimum raw byte length of a valid sealed secret (suite + enc + tag, empty plaintext).
pub const MIN_SEALED_LEN: usize = 1 + KEY_LEN + AUTH_TAG_LEN;

/// HPKE info string binding sealed blobs to `authsu` secret responses.
pub const INFO: &[u8] = b"authsu secret v1";

/// Fixed 16-byte ASN.1 DER prefix for an RFC 8410 X25519 PKCS#8 `OneAsymmetricKey`.
///
/// ```text
/// 30 2e                SEQUENCE (46 bytes)
///   02 01 00           INTEGER 0 (v1)
///   30 05              SEQUENCE (AlgorithmIdentifier)
///     06 03 2b 65 6e   OID 1.3.101.110 (id-X25519)
///   04 22              OCTET STRING (34 bytes)
///     04 20            OCTET STRING (32 bytes, CurvePrivateKey)
/// ```
const PKCS8_X25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

const PKCS8_DER_LEN: usize = PKCS8_X25519_PREFIX.len() + KEY_LEN;
const PEM_HEADER: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_FOOTER: &str = "-----END PRIVATE KEY-----";

type Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type Aead = AesGcm128;

/// Errors produced when parsing, sealing, opening, or serializing keys and sealed blobs.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// The base64url or base64 encoding was invalid or non-canonical.
    InvalidEncoding,
    /// The suite byte is not supported by this version of `susu`.
    UnsupportedSuite(u8),
    /// The recipient or sealed blob did not have a valid byte length.
    InvalidLength,
    /// The public key bytes are not a valid X25519 point (e.g., low-order point).
    InvalidPublicKey,
    /// The private key bytes are invalid (e.g., all-zero scalar).
    InvalidPrivateKey,
    /// The PEM text is malformed or does not contain an X25519 PKCS#8 private key.
    InvalidPem,
    /// HPKE encryption failed.
    SealFailed,
    /// HPKE decryption or authentication failed (wrong key, tampered ciphertext, or wrong info).
    OpenFailed,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding => f.write_str("invalid base64 encoding"),
            Self::UnsupportedSuite(suite) => write!(f, "unsupported cipher suite: {suite}"),
            Self::InvalidLength => f.write_str("invalid sealed or key length"),
            Self::InvalidPublicKey => f.write_str("invalid X25519 public key"),
            Self::InvalidPrivateKey => f.write_str("invalid X25519 private key"),
            Self::InvalidPem => f.write_str("invalid X25519 PKCS#8 PEM private key"),
            Self::SealFailed => f.write_str("failed to seal plaintext"),
            Self::OpenFailed => f.write_str("failed to open sealed secret"),
        }
    }
}

impl std::error::Error for SealError {}

/// An X25519 public key in the `authsu` recipient format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    inner: <Kem as hpke::Kem>::PublicKey,
    bytes: [u8; KEY_LEN],
}

impl PublicKey {
    fn from_hpke_pk(inner: <Kem as hpke::Kem>::PublicKey) -> Self {
        let mut bytes = [0u8; KEY_LEN];
        inner.write_exact(&mut bytes);
        Self { inner, bytes }
    }

    /// Encodes the public key as the 44-character unpadded base64url recipient string
    /// expected by `authsu` (`[SUITE_X25519] || 32-byte key`).
    #[must_use]
    pub fn encode_recipient(&self) -> String {
        let mut raw = [0u8; RECIPIENT_LEN];
        raw[0] = SUITE_X25519;
        raw[1..].copy_from_slice(&self.bytes);
        URL_SAFE_NO_PAD.encode(raw)
    }

    /// Parses a 44-character unpadded base64url recipient string.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if the string is not canonical unpadded base64url,
    /// has the wrong length, names an unsupported suite, or holds an invalid X25519 point.
    pub fn decode_recipient(encoded: &str) -> Result<Self, SealError> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SealError::InvalidEncoding)?;
        let Some((&suite, key_bytes)) = raw.split_first() else {
            return Err(SealError::InvalidLength);
        };
        if suite != SUITE_X25519 {
            return Err(SealError::UnsupportedSuite(suite));
        }
        let inner = <Kem as hpke::Kem>::PublicKey::from_bytes(key_bytes)
            .map_err(|_| SealError::InvalidLength)?;
        let pk = Self::from_hpke_pk(inner);
        validate_x25519_public_bytes(&pk.bytes)?;
        Ok(pk)
    }

    /// Returns the raw 32-byte X25519 public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

/// An X25519 private key held in zeroizing memory.
///
/// Its [`fmt::Debug`] implementation always prints `PrivateKey([REDACTED])` so key
/// material is never exposed in debug logs or assertion failures.
pub struct PrivateKey {
    inner: <Kem as hpke::Kem>::PrivateKey,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    /// Generates a fresh random X25519 key pair using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> (Self, PublicKey) {
        let (sk, pk) = Kem::gen_keypair();
        (Self { inner: sk }, PublicKey::from_hpke_pk(pk))
    }

    /// Parses a private key from raw 32-byte X25519 scalar bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidLength`] if `bytes.len() != KEY_LEN`, or
    /// [`SealError::InvalidPrivateKey`] if `bytes` is the all-zero scalar.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(bytes)
            .map_err(|_| SealError::InvalidLength)?;
        if bytes.iter().all(|&b| b == 0) {
            return Err(SealError::InvalidPrivateKey);
        }
        Ok(Self { inner: sk })
    }

    /// Serializes this private key as a standard RFC 8410 PKCS#8 PEM document.
    #[must_use]
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let mut der = Zeroizing::new([0u8; PKCS8_DER_LEN]);
        der[..PKCS8_X25519_PREFIX.len()].copy_from_slice(&PKCS8_X25519_PREFIX);
        self.inner
            .write_exact(&mut der[PKCS8_X25519_PREFIX.len()..]);
        let b64 = Zeroizing::new(STANDARD.encode(*der));
        Zeroizing::new(format!("{PEM_HEADER}\n{}\n{PEM_FOOTER}\n", *b64))
    }

    /// Parses an RFC 8410 X25519 PKCS#8 PEM private key.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::InvalidPem`] if the PEM framing, base64 body, DER length,
    /// or X25519 `AlgorithmIdentifier` prefix is invalid.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, SealError> {
        let trimmed = pem.trim();
        let rest = trimmed
            .strip_prefix(PEM_HEADER)
            .ok_or(SealError::InvalidPem)?;
        let body = rest.strip_suffix(PEM_FOOTER).ok_or(SealError::InvalidPem)?;
        let compact: Zeroizing<String> = Zeroizing::new(
            body.chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>(),
        );
        let der = Zeroizing::new(
            STANDARD
                .decode(compact.as_bytes())
                .map_err(|_| SealError::InvalidPem)?,
        );
        if der.len() != PKCS8_DER_LEN || !der.starts_with(&PKCS8_X25519_PREFIX) {
            return Err(SealError::InvalidPem);
        }
        Self::from_raw_bytes(&der[PKCS8_X25519_PREFIX.len()..]).map_err(|_| SealError::InvalidPem)
    }

    /// Derives the corresponding X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_hpke_pk(Kem::sk_to_pk(&self.inner))
    }
}

/// A parsed `authsu` sealed secret ready to be opened with a [`PrivateKey`].
#[derive(Clone)]
pub struct SealedSecret {
    enc: <Kem as hpke::Kem>::EncappedKey,
    ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecret")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl SealedSecret {
    /// Parses a canonical unpadded base64url sealed secret string.
    ///
    /// # Errors
    ///
    /// Returns [`SealError`] if the string is not valid unpadded base64url, has an
    /// unsupported suite byte, or is shorter than `MIN_SEALED_LEN`.
    pub fn parse(encoded: &str) -> Result<Self, SealError> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SealError::InvalidEncoding)?;
        let Some((&suite, rest)) = raw.split_first() else {
            return Err(SealError::InvalidLength);
        };
        if suite != SUITE_X25519 {
            return Err(SealError::UnsupportedSuite(suite));
        }
        let (enc_slice, ct_slice) = if rest.len() >= KEY_LEN {
            rest.split_at(KEY_LEN)
        } else {
            (rest, &[][..])
        };
        let enc = parse_encapped_key(enc_slice)?;
        if ct_slice.len() < AUTH_TAG_LEN {
            return Err(SealError::InvalidLength);
        }
        let ciphertext = ct_slice.to_vec();
        Ok(Self { enc, ciphertext })
    }

    /// Opens this sealed secret using `private_key`, returning the plaintext in
    /// zeroizing memory.
    ///
    /// # Errors
    ///
    /// Returns [`SealError::OpenFailed`] if the key does not match or the ciphertext
    /// fails authentication.
    pub fn open(&self, private_key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let plaintext = hpke::single_shot_open::<Aead, Kdf, Kem>(
            &OpModeR::Base,
            &private_key.inner,
            &self.enc,
            INFO,
            &self.ciphertext,
            &[],
        )
        .map_err(|_| SealError::OpenFailed)?;
        Ok(Zeroizing::new(plaintext))
    }
}

fn parse_encapped_key(bytes: &[u8]) -> Result<<Kem as hpke::Kem>::EncappedKey, SealError> {
    let enc =
        <Kem as hpke::Kem>::EncappedKey::from_bytes(bytes).map_err(|_| SealError::InvalidLength)?;
    let mut enc_bytes = [0u8; KEY_LEN];
    enc.write_exact(&mut enc_bytes);
    validate_x25519_public_bytes(&enc_bytes)?;
    Ok(enc)
}

/// Seals `plaintext` to `recipient` using `authsu`'s HPKE suite and wire format.
///
/// # Errors
///
/// Returns [`SealError::SealFailed`] if the recipient key cannot be sealed to.
pub fn seal(recipient: &PublicKey, plaintext: &[u8]) -> Result<String, SealError> {
    seal_to_hpke_pk(&recipient.inner, plaintext)
}

fn seal_to_hpke_pk(
    pk: &<Kem as hpke::Kem>::PublicKey,
    plaintext: &[u8],
) -> Result<String, SealError> {
    let (enc, ciphertext) =
        hpke::single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, pk, INFO, plaintext, &[])
            .map_err(|_| SealError::SealFailed)?;
    let mut raw = Vec::with_capacity(1 + KEY_LEN + ciphertext.len());
    raw.push(SUITE_X25519);
    raw.extend_from_slice(&enc.to_bytes());
    raw.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(&raw))
}

fn validate_x25519_public_bytes(bytes: &[u8; KEY_LEN]) -> Result<(), SealError> {
    // Low-order Curve25519 points (order 1, 2, 4, 8) produce an all-zero shared secret
    // and are rejected by RFC 7748 / Go's crypto/ecdh.
    const LOW_ORDER_POINTS: [[u8; KEY_LEN]; 7] = [
        [0; KEY_LEN],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let mut masked = *bytes;
    masked[31] &= 0x7f;
    if LOW_ORDER_POINTS.contains(&masked) {
        return Err(SealError::InvalidPublicKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Pinned cross-implementation vector generated by Go's `crypto/x509` and `crypto/hpke`
    // using the exact parameters of `authsu/internal/seal/seal.go`.
    const GO_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g
-----END PRIVATE KEY-----
";
    const GO_RECIPIENT: &str = "AQejfLwUIJPIt1XcGxDobLQmN0rRaqhT7QvfwLK4bRx8";
    const GO_SECRET: &str = "susu_inv_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
    const GO_SEALED: &str = "ASQJ2_CWjjfNMLtDCW8LRDU75hRyA-Dmz922n_VrvdVyZeXEtOQkGYFdPcKdEzIROh2fYdayV5uAwMjWvc06RK05aVE_27761xoXOBnM5drjsqXZgUaCJ3I_hiZZeW8JGcC8Eyg";

    #[test]
    fn interop_with_go_authsu_seal_and_pkcs8_pem() {
        let sk = PrivateKey::from_pkcs8_pem(GO_PKCS8_PEM).expect("valid Go PKCS#8 PEM");

        // Re-encoding produces a canonical RFC 8410 PKCS#8 PEM (with RFC 7748 scalar clamping)
        // that round-trips identically and derives the exact same public key.
        let reencoded = sk.to_pkcs8_pem();
        let reparsed = PrivateKey::from_pkcs8_pem(&reencoded).expect("valid re-encoded PEM");
        assert_eq!(reparsed.to_pkcs8_pem().as_str(), reencoded.as_str());

        let pk = sk.public_key();
        assert_eq!(pk.encode_recipient(), GO_RECIPIENT);
        assert_eq!(reparsed.public_key(), pk);
        assert_eq!(
            PublicKey::decode_recipient(GO_RECIPIENT).expect("valid Go recipient"),
            pk
        );

        let sealed = SealedSecret::parse(GO_SEALED).expect("valid Go sealed secret");
        let opened = sealed.open(&sk).expect("opens Go-sealed secret");
        assert_eq!(opened.as_slice(), GO_SECRET.as_bytes());
        assert_eq!(
            sealed
                .open(&reparsed)
                .expect("reparsed key opens")
                .as_slice(),
            GO_SECRET.as_bytes()
        );
    }

    #[test]
    fn seal_and_open_round_trip_table() {
        let cases: &[(&str, &[u8])] = &[
            ("empty", b""),
            (
                "api_key",
                b"susu_key_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ("non_ascii", "h\u{00e9}llo \u{4e16}\u{754c}".as_bytes()),
            ("binary_non_utf8", &[0x00, 0xff, 0xfe, 0x80, 0x01]),
            ("large_payload", &[0x42; 4096]),
        ];

        for &(name, plaintext) in cases {
            let (sk, pk) = PrivateKey::generate();
            assert_eq!(pk.as_bytes().len(), KEY_LEN);
            assert_eq!(sk.public_key(), pk);

            let first = seal(&pk, plaintext).expect("seal first");
            let second = seal(&pk, plaintext).expect("seal second");
            assert_ne!(first, second, "{name}: seals must be fresh");

            let raw = URL_SAFE_NO_PAD.decode(&first).expect("valid base64url");
            assert_eq!(
                raw.len(),
                1 + KEY_LEN + plaintext.len() + AUTH_TAG_LEN,
                "{name}: wire length"
            );

            let parsed = SealedSecret::parse(&first).expect("parse sealed");
            let opened = parsed.open(&sk).expect("open sealed");
            assert_eq!(opened.as_slice(), plaintext, "{name}: round-trip mismatch");

            let (other_sk, _) = PrivateKey::generate();
            assert_eq!(
                parsed.open(&other_sk),
                Err(SealError::OpenFailed),
                "{name}: wrong key must fail"
            );

            // Flip bits in the encapsulated key, ciphertext body (if present), and AEAD tag;
            // all must fail authentication.
            let mut tamper_positions = vec![1, raw.len() - 1];
            if !plaintext.is_empty() {
                tamper_positions.push(1 + KEY_LEN);
            }
            for pos in tamper_positions {
                let mut tampered = raw.clone();
                tampered[pos] ^= 0x01;
                let tampered_b64 = URL_SAFE_NO_PAD.encode(tampered);
                let tampered_sealed = SealedSecret::parse(&tampered_b64).expect("parse tampered");
                assert_eq!(
                    tampered_sealed.open(&sk),
                    Err(SealError::OpenFailed),
                    "{name}: tampered byte at offset {pos} must fail"
                );
            }
        }
    }

    #[test]
    fn decode_recipient_rejects_invalid_inputs() {
        let (_, good_pk) = PrivateKey::generate();
        let good_raw = {
            let mut v = vec![SUITE_X25519];
            v.extend_from_slice(good_pk.as_bytes());
            v
        };

        let low_order_two = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        let mut all_zero_with_high_bit = [0u8; KEY_LEN];
        all_zero_with_high_bit[31] = 0x80;

        let cases: Vec<(&str, String, SealError)> = vec![
            ("empty", String::new(), SealError::InvalidLength),
            (
                "invalid_base64",
                "!!!".to_owned(),
                SealError::InvalidEncoding,
            ),
            (
                "padded_base64",
                format!("{}=", URL_SAFE_NO_PAD.encode(&good_raw[..30])),
                SealError::InvalidEncoding,
            ),
            (
                "non_canonical_trailing_bits",
                // 1 raw byte encodes to 2 base64url chars (12 bits = 8 data + 4 spare).
                // 'AB' has non-zero spare bits and must be rejected as non-canonical.
                "AB".to_owned(),
                SealError::InvalidEncoding,
            ),
            (
                "only_suite_byte",
                URL_SAFE_NO_PAD.encode([SUITE_X25519]),
                SealError::InvalidLength,
            ),
            (
                "short_key",
                URL_SAFE_NO_PAD.encode(&good_raw[..RECIPIENT_LEN - 1]),
                SealError::InvalidLength,
            ),
            (
                "long_key",
                URL_SAFE_NO_PAD.encode([good_raw.as_slice(), &[0]].concat()),
                SealError::InvalidLength,
            ),
            (
                "suite_zero",
                URL_SAFE_NO_PAD.encode([&[0u8][..], good_pk.as_bytes()].concat()),
                SealError::UnsupportedSuite(0),
            ),
            (
                "unknown_suite",
                URL_SAFE_NO_PAD.encode([&[2u8][..], good_pk.as_bytes()].concat()),
                SealError::UnsupportedSuite(2),
            ),
            (
                "all_zero_point",
                URL_SAFE_NO_PAD.encode([&[SUITE_X25519][..], &[0u8; KEY_LEN]].concat()),
                SealError::InvalidPublicKey,
            ),
            (
                "all_zero_high_bit",
                URL_SAFE_NO_PAD.encode([&[SUITE_X25519][..], &all_zero_with_high_bit].concat()),
                SealError::InvalidPublicKey,
            ),
            (
                "low_order_two",
                URL_SAFE_NO_PAD.encode([&[SUITE_X25519][..], &low_order_two].concat()),
                SealError::InvalidPublicKey,
            ),
        ];

        for (name, input, expected) in cases {
            assert_eq!(
                PublicKey::decode_recipient(&input),
                Err(expected),
                "case '{name}'"
            );
        }
    }

    #[test]
    fn parse_sealed_rejects_invalid_inputs() {
        let (_, valid_pk) = PrivateKey::generate();
        let cases: Vec<(&str, String, SealError)> = vec![
            ("empty", String::new(), SealError::InvalidLength),
            ("not_base64", "@@@".to_owned(), SealError::InvalidEncoding),
            (
                "non_canonical_trailing_bits",
                // 1 raw byte encodes to 2 base64url chars (12 bits = 8 data + 4 spare).
                // 'AB' has non-zero spare bits and must be rejected as non-canonical.
                "AB".to_owned(),
                SealError::InvalidEncoding,
            ),
            (
                "only_suite_byte",
                URL_SAFE_NO_PAD.encode([SUITE_X25519]),
                SealError::InvalidLength,
            ),
            (
                "wrong_suite",
                URL_SAFE_NO_PAD.encode([&[9u8][..], &[0u8; KEY_LEN + AUTH_TAG_LEN]].concat()),
                SealError::UnsupportedSuite(9),
            ),
            (
                "one_byte_too_short",
                URL_SAFE_NO_PAD.encode(
                    [
                        &[SUITE_X25519][..],
                        valid_pk.as_bytes(),
                        &[0u8; AUTH_TAG_LEN - 1],
                    ]
                    .concat(),
                ),
                SealError::InvalidLength,
            ),
            (
                "low_order_zero_enc",
                URL_SAFE_NO_PAD
                    .encode([&[SUITE_X25519][..], &[0u8; KEY_LEN + AUTH_TAG_LEN]].concat()),
                SealError::InvalidPublicKey,
            ),
            (
                "low_order_one_enc",
                URL_SAFE_NO_PAD
                    .encode([&[SUITE_X25519, 1][..], &[0u8; KEY_LEN - 1 + AUTH_TAG_LEN]].concat()),
                SealError::InvalidPublicKey,
            ),
        ];

        for (name, input, expected) in cases {
            assert_eq!(
                SealedSecret::parse(&input).unwrap_err(),
                expected,
                "case '{name}'"
            );
        }
    }

    #[test]
    fn pkcs8_pem_parsing_cases() {
        // Valid PEM with extra whitespace around and inside body.
        let spaced = format!(
            "\n  {PEM_HEADER}\n  MC4CAQAwBQYDK2VuBCIE\r\n  IAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g \n{PEM_FOOTER}  \n"
        );
        let parsed = PrivateKey::from_pkcs8_pem(&spaced).expect("whitespace-padded PEM");
        assert_eq!(parsed.public_key().encode_recipient(), GO_RECIPIENT);

        // Wrong OID (Ed25519 = 2b 65 70 instead of X25519 = 2b 65 6e).
        let mut wrong_oid = [0u8; PKCS8_DER_LEN];
        wrong_oid[..PKCS8_X25519_PREFIX.len()].copy_from_slice(&PKCS8_X25519_PREFIX);
        wrong_oid[11] = 0x70;
        let wrong_oid_pem = format!(
            "{PEM_HEADER}\n{}\n{PEM_FOOTER}\n",
            STANDARD.encode(wrong_oid)
        );

        let short_der_pem = format!(
            "{PEM_HEADER}\n{}\n{PEM_FOOTER}\n",
            STANDARD.encode([0u8; 10])
        );

        // All-zero private key scalar in valid PKCS#8 PEM framing must be rejected.
        let mut zero_key_der = [0u8; PKCS8_DER_LEN];
        zero_key_der[..PKCS8_X25519_PREFIX.len()].copy_from_slice(&PKCS8_X25519_PREFIX);
        let zero_key_pem = format!(
            "{PEM_HEADER}\n{}\n{PEM_FOOTER}\n",
            STANDARD.encode(zero_key_der)
        );

        let invalid_cases: &[(&str, &str)] = &[
            ("empty", ""),
            ("missing_header", "MC4CAQAw\n-----END PRIVATE KEY-----"),
            ("missing_footer", "-----BEGIN PRIVATE KEY-----\nMC4CAQAw"),
            (
                "bad_base64",
                "-----BEGIN PRIVATE KEY-----\n!!!not-base64!!!\n-----END PRIVATE KEY-----",
            ),
            ("short_der", &short_der_pem),
            ("wrong_oid_ed25519", &wrong_oid_pem),
            ("all_zero_scalar", &zero_key_pem),
            (
                "rsa_pkcs1_header",
                "-----BEGIN RSA PRIVATE KEY-----\nMC4CAQAw\n-----END RSA PRIVATE KEY-----",
            ),
        ];

        for &(name, pem) in invalid_cases {
            assert_eq!(
                PrivateKey::from_pkcs8_pem(pem).unwrap_err(),
                SealError::InvalidPem,
                "case '{name}'"
            );
        }
    }

    #[test]
    fn private_key_generation_and_debug_redaction() {
        let (sk, pk) = PrivateKey::generate();
        let (_, pk2) = PrivateKey::generate();
        assert_ne!(pk, pk2, "freshly generated keys must be unique");
        assert_eq!(
            PublicKey::decode_recipient(&pk.encode_recipient()).expect("generated key is valid"),
            pk
        );
        assert_eq!(format!("{sk:?}"), "PrivateKey([REDACTED])");

        let parsed = SealedSecret::parse(GO_SEALED).expect("valid");
        assert!(format!("{parsed:?}").contains("SealedSecret"));
    }

    #[test]
    fn rejects_invalid_raw_keys_and_low_order_seal_target() {
        assert_eq!(
            PrivateKey::from_raw_bytes(&[1u8; 16]).unwrap_err(),
            SealError::InvalidLength
        );
        assert_eq!(
            PrivateKey::from_raw_bytes(&[0u8; KEY_LEN]).unwrap_err(),
            SealError::InvalidPrivateKey
        );
        assert_eq!(
            parse_encapped_key(&[0u8; 16]).err(),
            Some(SealError::InvalidLength)
        );
        let zero_pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&[0u8; KEY_LEN]).expect("32 bytes");
        assert_eq!(
            seal_to_hpke_pk(&zero_pk, b"secret").unwrap_err(),
            SealError::SealFailed
        );
    }

    #[test]
    fn domain_separation_rejects_mismatched_info_or_aad() {
        let (sk, pk) = PrivateKey::generate();
        for (wrong_info, wrong_aad) in [(b"wrong info".as_slice(), b"".as_slice()), (INFO, b"aad")]
        {
            let (enc, ct) = hpke::single_shot_seal::<Aead, Kdf, Kem>(
                &OpModeS::Base,
                &pk.inner,
                wrong_info,
                b"secret",
                wrong_aad,
            )
            .expect("seal with mismatched domain");
            let mut raw = vec![SUITE_X25519];
            raw.extend_from_slice(&enc.to_bytes());
            raw.extend_from_slice(&ct);
            let blob = SealedSecret::parse(&URL_SAFE_NO_PAD.encode(raw)).expect("parse");
            assert_eq!(blob.open(&sk), Err(SealError::OpenFailed));
        }
    }

    #[test]
    fn seal_error_display_and_debug() {
        let errors = [
            (SealError::InvalidEncoding, "invalid base64 encoding"),
            (
                SealError::UnsupportedSuite(7),
                "unsupported cipher suite: 7",
            ),
            (SealError::InvalidLength, "invalid sealed or key length"),
            (SealError::InvalidPublicKey, "invalid X25519 public key"),
            (SealError::InvalidPrivateKey, "invalid X25519 private key"),
            (
                SealError::InvalidPem,
                "invalid X25519 PKCS#8 PEM private key",
            ),
            (SealError::SealFailed, "failed to seal plaintext"),
            (SealError::OpenFailed, "failed to open sealed secret"),
        ];
        for (err, expected) in errors {
            assert_eq!(err.to_string(), expected);
            assert_ne!(format!("{err:?}"), "");
        }
    }
}
