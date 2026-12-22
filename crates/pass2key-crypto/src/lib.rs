//! Audited `RustCrypto` cryptographic primitives for `pass2key`.
//!
//! - Password-based KDF: Argon2id (RFC 9106)
//! - Authenticated encryption: XChaCha20-Poly1305 (256-bit key, 192-bit random nonce)
//! - Signatures: NIST P-256 ECDSA (ES256, ASN.1 DER) + canonical `COSE_Key` encoding
//! - Memory safety: sensitive key material wrapped in `Zeroizing` / `ZeroizeOnDrop`

pub mod pin_protocol;

pub use pin_protocol::{
    PinKeyAgreement, PinProtocol, PinSharedSecret, authenticate_hmac, hash_pin_left16, verify_hmac,
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use hmac::{Hmac, Mac};
use p256::EncodedPoint;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of Argon2id salt in bytes (256 bits).
pub const SALT_LEN: usize = 32;

/// Length of XChaCha20-Poly1305 nonce in bytes (192 bits).
pub const NONCE_LEN: usize = 24;

/// Length of symmetric vault encryption key in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// Length of a P-256 private scalar in bytes.
pub const P256_SCALAR_LEN: usize = 32;

/// Length of an Ed25519 private seed in bytes.
pub const ED25519_SEED_LEN: usize = 32;

/// Cryptographic operation errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Argon2id parameter or derivation failure.
    #[error("key derivation failed: {0}")]
    Kdf(String),
    /// AEAD encryption failure.
    #[error("encryption failed")]
    Encrypt,
    /// AEAD authentication/decryption failure (wrong password or corrupted data).
    #[error("decryption failed: invalid password or corrupted ciphertext")]
    Decrypt,
    /// Invalid P-256 key material or signature.
    #[error("elliptic curve key error: {0}")]
    EllipticCurve(String),
    /// CBOR encoding error for COSE key.
    #[error("COSE key encoding error: {0}")]
    CoseEncode(String),
    /// Invalid BIP-39 24-word recovery phrase or checksum mismatch.
    #[error("invalid recovery phrase: {0}")]
    InvalidRecoveryPhrase(String),
}

/// Argon2id memory, iteration, and parallelism parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (e.g. `65536` = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl KdfParams {
    /// Strong interactive desktop defaults (64 MiB RAM, 3 iterations, 1 lane).
    #[must_use]
    pub const fn default_production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight parameters for fast deterministic unit tests only.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::default_production()
    }
}

/// Generate `N` cryptographically secure random bytes using the OS CSPRNG.
#[must_use]
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Compute SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute full 32-byte HMAC-SHA-256 (used by CTAP2 `hmac-secret` / WebAuthn PRF).
#[must_use]
pub fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Generate a fresh 256-bit CSPRNG optional emergency recovery phrase encoded
/// as 24 standard BIP-39 English words (includes 8-bit SHA-256 checksum).
#[must_use]
pub fn generate_recovery_phrase() -> Zeroizing<String> {
    let entropy = Zeroizing::new(random_bytes::<32>());
    let mnemonic = bip39::Mnemonic::from_entropy(entropy.as_slice())
        .expect("32-byte entropy always produces a valid 24-word BIP-39 mnemonic");
    Zeroizing::new(mnemonic.to_string())
}

/// Validate and normalize a user-entered 24-word BIP-39 recovery phrase
/// (trims whitespace, collapses spaces, lowercases, verifies BIP-39 checksum).
pub fn normalize_recovery_phrase(input: &str) -> Result<Zeroizing<String>, CryptoError> {
    let collapsed = input
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &collapsed)
        .map_err(|err| CryptoError::InvalidRecoveryPhrase(err.to_string()))?;
    if mnemonic.word_count() != 24 {
        return Err(CryptoError::InvalidRecoveryPhrase(format!(
            "expected 24 words, got {}",
            mnemonic.word_count()
        )));
    }
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Derive a 256-bit key encryption key from `password` and `salt` using Argon2id v19.
pub fn derive_key_argon2id(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|err| CryptoError::Kdf(err.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|err| CryptoError::Kdf(err.to_string()))?;
    Ok(out)
}

/// Encrypt `plaintext` using XChaCha20-Poly1305 with associated authenticated data `aad`.
pub fn encrypt_xchacha20_poly1305(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

/// Decrypt and authenticate `ciphertext` using XChaCha20-Poly1305 with `aad`.
pub fn decrypt_xchacha20_poly1305(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(plaintext))
}

/// NIST P-256 ECDSA key pair used for WebAuthn/CTAP2 ES256 (`alg: -7`) credentials.
///
/// Private scalar bytes are zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Es256KeyPair {
    scalar: [u8; P256_SCALAR_LEN],
}

impl std::fmt::Debug for Es256KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Es256KeyPair")
            .field("scalar", &"<redacted>")
            .finish()
    }
}

impl Es256KeyPair {
    /// Generate a fresh random P-256 signing key pair.
    #[must_use]
    pub fn generate() -> Self {
        let signing_key = SigningKey::random(&mut OsRng);
        let bytes = signing_key.to_bytes();
        let mut scalar = [0u8; P256_SCALAR_LEN];
        scalar.copy_from_slice(&bytes);
        Self { scalar }
    }

    /// Reconstruct a key pair from a 32-byte P-256 secret scalar.
    pub fn from_private_bytes(bytes: &[u8; P256_SCALAR_LEN]) -> Result<Self, CryptoError> {
        let _ = SigningKey::from_slice(bytes)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))?;
        Ok(Self { scalar: *bytes })
    }

    /// Return a zeroizing copy of the raw 32-byte private scalar.
    #[must_use]
    pub fn private_bytes(&self) -> Zeroizing<[u8; P256_SCALAR_LEN]> {
        Zeroizing::new(self.scalar)
    }

    fn signing_key(&self) -> Result<SigningKey, CryptoError> {
        SigningKey::from_slice(&self.scalar)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))
    }

    /// Return the uncompressed affine public key coordinates `(x, y)`.
    pub fn public_xy(&self) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        let signing = self.signing_key()?;
        let verifying = VerifyingKey::from(&signing);
        let point = verifying.to_encoded_point(false);
        let x_bytes = point
            .x()
            .ok_or_else(|| CryptoError::EllipticCurve("missing X coordinate".to_owned()))?;
        let y_bytes = point
            .y()
            .ok_or_else(|| CryptoError::EllipticCurve("missing Y coordinate".to_owned()))?;

        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(x_bytes);
        y.copy_from_slice(y_bytes);
        Ok((x, y))
    }

    /// Sign `message` with ECDSA-SHA256 (ES256) and return an ASN.1 DER signature.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let signing = self.signing_key()?;
        let sig: DerSignature = signing.sign(message);
        Ok(sig.as_bytes().to_vec())
    }

    /// Encode the public key as a strict CTAP2 canonical CBOR `COSE_Key` map.
    ///
    /// Canonical key order for CTAP2 Section 6:
    /// - `1` (`0x01`): `2` (kty = EC2)
    /// - `3` (`0x03`): `-7` (alg = ES256)
    /// - `-1` (`0x20`): `1` (crv = P-256)
    /// - `-2` (`0x21`): `x` (32-byte bstr)
    /// - `-3` (`0x22`): `y` (32-byte bstr)
    pub fn cose_public_key_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let (x, y) = self.public_xy()?;
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-7).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(x.to_vec())),
            (Value::Integer((-3).into()), Value::Bytes(y.to_vec())),
        ]);

        let mut out = Vec::with_capacity(80);
        ciborium::into_writer(&map, &mut out)
            .map_err(|err| CryptoError::CoseEncode(err.to_string()))?;
        Ok(out)
    }

    /// Verify an ASN.1 DER ES256 signature against affine coordinates `(x, y)`.
    pub fn verify_der(
        x: &[u8; 32],
        y: &[u8; 32],
        message: &[u8],
        der_signature: &[u8],
    ) -> Result<(), CryptoError> {
        let point = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
        let verifying = VerifyingKey::from_encoded_point(&point)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))?;
        let sig = DerSignature::try_from(der_signature)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))?;
        verifying
            .verify(message, &sig)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))
    }
}

/// Ed25519 signing key pair used for WebAuthn/CTAP2 `EdDSA` (`alg: -8`) credentials
/// and `OpenSSH` `ed25519-sk` hardware-backed SSH keys.
///
/// Private seed bytes are zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ed25519KeyPair {
    seed: [u8; ED25519_SEED_LEN],
}

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl Ed25519KeyPair {
    /// Generate a fresh random Ed25519 signing key pair.
    #[must_use]
    pub fn generate() -> Self {
        let signing_key = Ed25519SigningKey::generate(&mut OsRng);
        Self {
            seed: signing_key.to_bytes(),
        }
    }

    /// Reconstruct an Ed25519 key pair from a 32-byte private seed.
    #[must_use]
    pub fn from_private_bytes(bytes: &[u8; ED25519_SEED_LEN]) -> Self {
        Self { seed: *bytes }
    }

    /// Return a zeroizing copy of the raw 32-byte private seed.
    #[must_use]
    pub fn private_bytes(&self) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
        Zeroizing::new(self.seed)
    }

    /// Return the 32-byte compressed Ed25519 public key.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        let signing = Ed25519SigningKey::from_bytes(&self.seed);
        signing.verifying_key().to_bytes()
    }

    /// Sign `message` with Ed25519 and return the raw 64-byte signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signing = Ed25519SigningKey::from_bytes(&self.seed);
        let sig = signing.sign(message);
        sig.to_bytes().to_vec()
    }

    /// Encode the public key as a strict CTAP2 canonical CBOR OKP `COSE_Key` map.
    ///
    /// Canonical key order for CTAP2 Section 6:
    /// - `1` (`0x01`): `1` (kty = OKP)
    /// - `3` (`0x03`): `-8` (alg = `EdDSA`)
    /// - `-1` (`0x20`): `6` (crv = Ed25519)
    /// - `-2` (`0x21`): `x` (32-byte public key bstr)
    pub fn cose_public_key_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        let pub_bytes = self.public_bytes();
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer(3.into()), Value::Integer((-8).into())),
            (Value::Integer((-1).into()), Value::Integer(6.into())),
            (
                Value::Integer((-2).into()),
                Value::Bytes(pub_bytes.to_vec()),
            ),
        ]);

        let mut out = Vec::with_capacity(48);
        ciborium::into_writer(&map, &mut out)
            .map_err(|err| CryptoError::CoseEncode(err.to_string()))?;
        Ok(out)
    }

    /// Verify a 64-byte Ed25519 signature against a 32-byte public key.
    pub fn verify(
        public_bytes: &[u8; 32],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let verifying = Ed25519VerifyingKey::from_bytes(public_bytes)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))?;
        let sig = Ed25519Signature::from_slice(signature)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))?;
        verifying
            .verify(message, &sig)
            .map_err(|err| CryptoError::EllipticCurve(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_test_vector() {
        // NIST FIPS 180-4: SHA-256("abc")
        let digest = sha256(b"abc");
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn argon2id_deterministic_for_same_salt_and_params() {
        let salt = [0x42u8; SALT_LEN];
        let params = KdfParams::fast_for_tests();
        let k1 = derive_key_argon2id(b"correct horse battery staple", &salt, params).expect("kdf");
        let k2 = derive_key_argon2id(b"correct horse battery staple", &salt, params).expect("kdf");
        let k3 = derive_key_argon2id(b"different password", &salt, params).expect("kdf");
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, *k3);
    }

    #[test]
    fn xchacha20_poly1305_roundtrip_and_tamper_detection() {
        let key = random_bytes::<KEY_LEN>();
        let nonce = random_bytes::<NONCE_LEN>();
        let aad = b"P2KV\x01\x00";
        let plaintext = b"secret passkey material";

        let mut ct = encrypt_xchacha20_poly1305(&key, &nonce, aad, plaintext).expect("encrypt");
        let pt = decrypt_xchacha20_poly1305(&key, &nonce, aad, &ct).expect("decrypt");
        assert_eq!(pt.as_slice(), plaintext);

        // Tampered AAD must fail authentication.
        assert!(decrypt_xchacha20_poly1305(&key, &nonce, b"P2KV\x02\x00", &ct).is_err());

        // Tampered ciphertext must fail authentication.
        ct[0] ^= 0x01;
        assert!(decrypt_xchacha20_poly1305(&key, &nonce, aad, &ct).is_err());
    }

    #[test]
    fn es256_sign_verify_and_canonical_cose_key() {
        let kp = Es256KeyPair::generate();
        let (x, y) = kp.public_xy().expect("public xy");
        let msg = b"authData||clientDataHash";
        let sig = kp.sign_der(msg).expect("sign");

        Es256KeyPair::verify_der(&x, &y, msg, &sig).expect("valid signature");
        assert!(Es256KeyPair::verify_der(&x, &y, b"tampered", &sig).is_err());

        // Verify COSE_Key decodes with canonical key order 1, 3, -1, -2, -3.
        let cose = kp.cose_public_key_cbor().expect("cose");
        let decoded: Value = ciborium::from_reader(cose.as_slice()).expect("decode cose");
        let map = decoded.as_map().expect("cose map");
        let keys: Vec<i128> = map
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().unwrap()))
            .collect();
        assert_eq!(keys, vec![1, 3, -1, -2, -3]);
    }

    #[test]
    fn ed25519_sign_verify_and_canonical_cose_key() {
        let kp = Ed25519KeyPair::generate();
        let pub_bytes = kp.public_bytes();
        let msg = b"authData||clientDataHash";
        let sig = kp.sign(msg);
        assert_eq!(sig.len(), 64);

        Ed25519KeyPair::verify(&pub_bytes, msg, &sig).expect("valid ed25519 sig");
        assert!(Ed25519KeyPair::verify(&pub_bytes, b"tampered", &sig).is_err());

        // Roundtrip from private seed bytes.
        let kp2 = Ed25519KeyPair::from_private_bytes(&kp.private_bytes());
        assert_eq!(kp2.public_bytes(), pub_bytes);

        let cose = kp.cose_public_key_cbor().expect("cose");
        let decoded: Value = ciborium::from_reader(cose.as_slice()).expect("decode cose");
        let map = decoded.as_map().expect("cose map");
        let keys: Vec<i128> = map
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().unwrap()))
            .collect();
        assert_eq!(keys, vec![1, 3, -1, -2]);
    }

    #[test]
    fn hmac_sha256_rfc4231_deterministic() {
        let key = [0x0bu8; 32];
        let mac1 = hmac_sha256(&key, b"Hi There");
        let mac2 = hmac_sha256(&key, b"Hi There");
        let mac3 = hmac_sha256(&key, b"Different");
        assert_eq!(mac1, mac2);
        assert_ne!(mac1, mac3);
    }

    #[test]
    fn recovery_phrase_generates_24_bip39_words_and_validates_checksum() {
        let phrase = generate_recovery_phrase();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24);

        // Extra spaces and mixed case normalize identically.
        let messy = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
        let normalized = normalize_recovery_phrase(&messy).expect("valid phrase");
        assert_eq!(normalized.as_str(), phrase.as_str());

        // Corrupted checksum / wrong word count must fail.
        assert!(normalize_recovery_phrase("abandon abandon abandon").is_err());
        let mut tampered = words;
        tampered[23] = if tampered[23] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        assert!(normalize_recovery_phrase(&tampered.join(" ")).is_err());
    }
}
