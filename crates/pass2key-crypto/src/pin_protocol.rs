//! FIDO CTAP2 PIN/UV Auth Protocol 1 & 2 cryptographic primitives
//! (FIDO CTAP 2.1 Sections 6.5.6 and 6.5.7).

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use ciborium::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdh::diffie_hellman;
use p256::{EncodedPoint, PublicKey, SecretKey};
use rand_core::OsRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, random_bytes, sha256};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// CTAP2 PIN/UV Auth Protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PinProtocol {
    /// PIN/UV Auth Protocol One (`1`).
    V1 = 1,
    /// PIN/UV Auth Protocol Two (`2`).
    V2 = 2,
}

impl TryFrom<u8> for PinProtocol {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err(()),
        }
    }
}

/// Ephemeral P-256 ECDH key pair held by the authenticator for `authenticatorClientPIN`.
pub struct PinKeyAgreement {
    secret: SecretKey,
}

impl std::fmt::Debug for PinKeyAgreement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinKeyAgreement")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl PinKeyAgreement {
    /// Generate a fresh ephemeral P-256 ECDH key pair.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::random(&mut OsRng),
        }
    }

    /// Return uncompressed affine public coordinates `(x, y)`.
    pub fn public_xy(&self) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        let pub_key = self.secret.public_key();
        let point = EncodedPoint::from(pub_key);
        let x_bytes = point
            .x()
            .ok_or_else(|| CryptoError::EllipticCurve("missing ECDH X".to_owned()))?;
        let y_bytes = point
            .y()
            .ok_or_else(|| CryptoError::EllipticCurve("missing ECDH Y".to_owned()))?;
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(x_bytes);
        y.copy_from_slice(y_bytes);
        Ok((x, y))
    }

    /// Encode the authenticator's ephemeral public key as a canonical `COSE_Key`
    /// (`kty=2 (EC2)`, `alg=-25 (ECDH-ES+HKDF-256)`, `crv=1 (P-256)`).
    pub fn public_cose_value(&self) -> Result<Value, CryptoError> {
        let (x, y) = self.public_xy()?;
        Ok(Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-25).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(x.to_vec())),
            (Value::Integer((-3).into()), Value::Bytes(y.to_vec())),
        ]))
    }

    /// Derive the CTAP2 PIN Protocol 1 or 2 shared secret with peer `(x, y)`.
    pub fn derive_shared_secret(
        &self,
        peer_x: &[u8; 32],
        peer_y: &[u8; 32],
        protocol: PinProtocol,
    ) -> Result<PinSharedSecret, CryptoError> {
        let encoded = EncodedPoint::from_affine_coordinates(peer_x.into(), peer_y.into(), false);
        let peer_pub = PublicKey::from_sec1_bytes(encoded.as_bytes())
            .map_err(|_| CryptoError::EllipticCurve("invalid peer P-256 public key".to_owned()))?;

        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer_pub.as_affine());
        let z = Zeroizing::new(*shared.raw_secret_bytes());

        match protocol {
            PinProtocol::V1 => {
                let k = sha256(z.as_slice());
                Ok(PinSharedSecret {
                    protocol,
                    hmac_key: k,
                    aes_key: k,
                })
            }
            PinProtocol::V2 => {
                let hkdf = Hkdf::<Sha256>::new(Some(&[0u8; 32]), z.as_slice());
                let mut hmac_key = [0u8; 32];
                let mut aes_key = [0u8; 32];
                hkdf.expand(b"CTAP2 HMAC key", &mut hmac_key)
                    .map_err(|_| CryptoError::Kdf("HKDF HMAC expand failed".to_owned()))?;
                hkdf.expand(b"CTAP2 AES key", &mut aes_key)
                    .map_err(|_| CryptoError::Kdf("HKDF AES expand failed".to_owned()))?;
                Ok(PinSharedSecret {
                    protocol,
                    hmac_key,
                    aes_key,
                })
            }
        }
    }
}

/// Derived shared symmetric keys for a single `authenticatorClientPIN` exchange.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinSharedSecret {
    #[zeroize(skip)]
    protocol: PinProtocol,
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl std::fmt::Debug for PinSharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinSharedSecret")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl PinSharedSecret {
    /// Encrypt block-aligned `plaintext` (multiple of 16 bytes, no padding) per CTAP2 spec.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.is_empty() || plaintext.len() % 16 != 0 {
            return Err(CryptoError::Encrypt);
        }
        let iv = match self.protocol {
            PinProtocol::V1 => [0u8; 16],
            PinProtocol::V2 => random_bytes::<16>(),
        };

        let mut buf = plaintext.to_vec();
        Aes256CbcEnc::new(&self.aes_key.into(), &iv.into())
            .encrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf, plaintext.len())
            .map_err(|_| CryptoError::Encrypt)?;

        match self.protocol {
            PinProtocol::V1 => Ok(buf),
            PinProtocol::V2 => {
                let mut out = Vec::with_capacity(16 + buf.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&buf);
                Ok(out)
            }
        }
    }

    /// Decrypt block-aligned `ciphertext` per CTAP2 PIN Protocol 1 or 2.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (iv, ct) = match self.protocol {
            PinProtocol::V1 => ([0u8; 16], ciphertext),
            PinProtocol::V2 => {
                if ciphertext.len() < 32 {
                    return Err(CryptoError::Decrypt);
                }
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&ciphertext[..16]);
                (iv, &ciphertext[16..])
            }
        };

        if ct.is_empty() || ct.len() % 16 != 0 {
            return Err(CryptoError::Decrypt);
        }

        let mut buf = Zeroizing::new(ct.to_vec());
        Aes256CbcDec::new(&self.aes_key.into(), &iv.into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|_| CryptoError::Decrypt)?;
        Ok(buf)
    }

    /// Compute CTAP2 `authenticate(key, message)` MAC.
    #[must_use]
    pub fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        authenticate_hmac(self.protocol, &self.hmac_key, message)
    }

    /// Verify a CTAP2 `pinUvAuthParam` tag in constant time.
    #[must_use]
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        verify_hmac(self.protocol, &self.hmac_key, message, tag)
    }
}

/// Compute `LEFT(SHA-256(pin_utf8), 16)` per CTAP2 PIN storage specification.
#[must_use]
pub fn hash_pin_left16(pin_utf8: &[u8]) -> Zeroizing<[u8; 16]> {
    let full = Zeroizing::new(sha256(pin_utf8));
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&full[..16]);
    out
}

/// Compute CTAP2 `authenticate(token, message)` for PIN Protocol 1 (16B) or 2 (32B).
#[must_use]
pub fn authenticate_hmac(protocol: PinProtocol, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    let full = mac.finalize().into_bytes();
    match protocol {
        PinProtocol::V1 => full[..16].to_vec(),
        PinProtocol::V2 => full.to_vec(),
    }
}

/// Verify a CTAP2 `pinUvAuthParam` MAC in constant time.
#[must_use]
pub fn verify_hmac(protocol: PinProtocol, key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let expected = authenticate_hmac(protocol, key, message);
    expected.len() == tag.len() && bool::from(expected.ct_eq(tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_protocol_v1_and_v2_roundtrip_ecdh_encrypt_decrypt_and_hmac() {
        for proto in [PinProtocol::V1, PinProtocol::V2] {
            let auth_ka = PinKeyAgreement::generate();
            let client_ka = PinKeyAgreement::generate();
            let (ax, ay) = auth_ka.public_xy().expect("auth xy");
            let (cx, cy) = client_ka.public_xy().expect("client xy");

            let s_auth = auth_ka
                .derive_shared_secret(&cx, &cy, proto)
                .expect("auth ss");
            let s_client = client_ka
                .derive_shared_secret(&ax, &ay, proto)
                .expect("client ss");

            let pin_block = [0x31u8; 64]; // padded 64-byte PIN block
            let ct = s_client.encrypt(&pin_block).expect("encrypt");
            let pt = s_auth.decrypt(&ct).expect("decrypt");
            assert_eq!(pt.as_slice(), &pin_block);

            let tag = s_client.authenticate(&ct);
            assert!(s_auth.verify(&ct, &tag));
            assert!(!s_auth.verify(&ct, &[0u8; 16]));
        }
    }
}
