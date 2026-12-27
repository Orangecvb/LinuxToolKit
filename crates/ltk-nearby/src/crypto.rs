//! Ephemeral cryptography helpers for MTA interoperability (`P8-T02-R08`).
//!
//! - Optional BLE GATT ECDH P-256 + AES-256-CTR payload obfuscation/confidentiality matching the
//!   public MTA wire format documented in MIT CatShare (`BleSecurity.kt`).
//!   **Security note**: Per C004 `P8-T02-R08`, unauthenticated ECDH + fixed-IV AES-CTR MUST NOT be
//!   treated as peer identity authentication or integrity protection; explicit user confirmation
//!   and session binding remain mandatory.
//! - Ephemeral per-session self-signed X.509 ECDSA P-256 identity generation for the MTA P2P
//!   TLS server via OpenSSL (`Zeroize` on secret material).

use crate::error::{NearbyError, Result};
use aes::Aes256;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::{X509NameBuilder, X509};
use p256::ecdh::diffie_hellman;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Legacy MTA BLE GATT AES-CTR IV (`"0102030405060708"`), documented in MIT CatShare.
const MTA_LEGACY_AES_CTR_IV: [u8; 16] = *b"0102030405060708";

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Ephemeral P-256 keypair for a single BLE GATT handshake session.
pub struct BleEcdhKeypair {
    secret: SecretKey,
    public_spki_b64: String,
}

impl BleEcdhKeypair {
    /// Generates a fresh ephemeral P-256 keypair using OS CSPRNG (`getrandom`).
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|err| NearbyError::Security(format!("CSPRNG failed for P-256 key: {err}")))?;
        let secret = SecretKey::from_bytes((&seed).into()).map_err(|_| {
            seed.zeroize();
            NearbyError::Security("failed to derive valid P-256 secret key".into())
        });
        seed.zeroize();
        let secret = secret?;
        let pub_key = secret.public_key();
        let spki = pub_key
            .to_public_key_der()
            .map_err(|err| NearbyError::Security(format!("SPKI encode failed: {err}")))?;
        let public_spki_b64 = base64::engine::general_purpose::STANDARD.encode(spki.as_bytes());
        Ok(Self {
            secret,
            public_spki_b64,
        })
    }

    /// Returns the base64-encoded X.509 SubjectPublicKeyInfo public key for `CHAR_STATUS` / `CHAR_P2P`.
    pub fn public_key_base64(&self) -> &str {
        &self.public_spki_b64
    }

    /// Derives the per-session AES-256-CTR cipher from the peer's base64 X.509 SPKI P-256 public key.
    pub fn derive_cipher(&self, peer_public_b64: &str) -> Result<MtaAesCtrCipher> {
        let der = base64::engine::general_purpose::STANDARD
            .decode(peer_public_b64.trim())
            .map_err(|err| NearbyError::Security(format!("invalid peer EC key base64: {err}")))?;
        let peer_pub = PublicKey::from_public_key_der(&der)
            .map_err(|err| NearbyError::Security(format!("invalid peer P-256 SPKI key: {err}")))?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer_pub.as_affine());
        let raw = shared.raw_secret_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(raw.as_slice());
        Ok(MtaAesCtrCipher { key })
    }
}

/// Legacy MTA BLE GATT AES-256-CTR field cipher (zeroized on drop).
pub struct MtaAesCtrCipher {
    key: [u8; 32],
}

impl Drop for MtaAesCtrCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MtaAesCtrCipher {
    /// Encrypts UTF-8 `plaintext` and returns base64 ciphertext.
    pub fn encrypt_base64(&self, plaintext: &str) -> String {
        let mut buf = plaintext.as_bytes().to_vec();
        let mut cipher = Aes256Ctr::new((&self.key).into(), (&MTA_LEGACY_AES_CTR_IV).into());
        cipher.apply_keystream(&mut buf);
        let out = base64::engine::general_purpose::STANDARD.encode(&buf);
        buf.zeroize();
        out
    }

    /// Decrypts base64 ciphertext back into UTF-8 text.
    pub fn decrypt_base64(&self, encoded: &str) -> Result<String> {
        let mut buf = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|err| {
                NearbyError::Security(format!("invalid GATT ciphertext base64: {err}"))
            })?;
        let mut cipher = Aes256Ctr::new((&self.key).into(), (&MTA_LEGACY_AES_CTR_IV).into());
        cipher.apply_keystream(&mut buf);
        let res = String::from_utf8(buf.clone())
            .map_err(|_| NearbyError::Security("decrypted GATT field is not valid UTF-8".into()));
        buf.zeroize();
        res
    }
}

/// Ephemeral per-session self-signed TLS identity for the local MTA sender server.
pub struct EphemeralTlsIdentity {
    /// X.509 certificate in OpenSSL representation.
    pub cert: X509,
    /// Private key in OpenSSL representation.
    pub pkey: PKey<openssl::pkey::Private>,
    /// Lowercase SHA-256 hex digest of the DER-encoded certificate.
    pub fingerprint_sha256: String,
}

/// Computes lowercase hex SHA-256 fingerprint of an OpenSSL `X509` certificate.
pub fn x509_fingerprint_sha256(cert: &X509) -> Result<String> {
    let der = cert
        .to_der()
        .map_err(|err| NearbyError::Security(format!("X509 DER encode failed: {err}")))?;
    let digest = Sha256::digest(&der);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Generates a fresh per-session self-signed ECDSA P-256 TLS certificate (never reused across sessions).
pub fn generate_ephemeral_tls_identity() -> Result<EphemeralTlsIdentity> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|err| NearbyError::Security(format!("EC group init failed: {err}")))?;
    let ec_key = EcKey::generate(&group)
        .map_err(|err| NearbyError::Security(format!("EC keygen failed: {err}")))?;
    let pkey = PKey::from_ec_key(ec_key)
        .map_err(|err| NearbyError::Security(format!("PKey wrap failed: {err}")))?;

    let mut name_builder = X509NameBuilder::new()
        .map_err(|err| NearbyError::Security(format!("X509 name init failed: {err}")))?;
    name_builder
        .append_entry_by_text("CN", "LinuxToolKit-MTA-Session")
        .map_err(|err| NearbyError::Security(format!("X509 CN failed: {err}")))?;
    let name = name_builder.build();

    let mut serial_bytes = [0u8; 8];
    getrandom::fill(&mut serial_bytes)
        .map_err(|err| NearbyError::Security(format!("serial CSPRNG failed: {err}")))?;
    serial_bytes[0] &= 0x7f;
    let serial_bn = BigNum::from_slice(&serial_bytes)
        .map_err(|err| NearbyError::Security(format!("serial BigNum failed: {err}")))?;
    let serial = serial_bn
        .to_asn1_integer()
        .map_err(|err| NearbyError::Security(format!("serial ASN1 failed: {err}")))?;

    let mut builder = X509::builder()
        .map_err(|err| NearbyError::Security(format!("X509 builder failed: {err}")))?;
    builder
        .set_version(2)
        .and_then(|()| builder.set_serial_number(&serial))
        .and_then(|()| builder.set_subject_name(&name))
        .and_then(|()| builder.set_issuer_name(&name))
        .and_then(|()| builder.set_pubkey(&pkey))
        .map_err(|err| NearbyError::Security(format!("X509 fields failed: {err}")))?;

    let not_before = Asn1Time::days_from_now(0)
        .map_err(|err| NearbyError::Security(format!("not_before failed: {err}")))?;
    let not_after = Asn1Time::days_from_now(1)
        .map_err(|err| NearbyError::Security(format!("not_after failed: {err}")))?;
    builder
        .set_not_before(&not_before)
        .and_then(|()| builder.set_not_after(&not_after))
        .and_then(|()| builder.sign(&pkey, MessageDigest::sha256()))
        .map_err(|err| NearbyError::Security(format!("X509 sign failed: {err}")))?;

    let cert = builder.build();
    let fingerprint_sha256 = x509_fingerprint_sha256(&cert)?;
    Ok(EphemeralTlsIdentity {
        cert,
        pkey,
        fingerprint_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_p256_and_aes_ctr_round_trip() -> Result<()> {
        let alice = BleEcdhKeypair::generate()?;
        let bob = BleEcdhKeypair::generate()?;
        let c_alice = alice.derive_cipher(bob.public_key_base64())?;
        let c_bob = bob.derive_cipher(alice.public_key_base64())?;

        let enc_ssid = c_alice.encrypt_base64("DIRECT-vv-123456");
        let enc_psk = c_alice.encrypt_base64("a1b2c3d4");
        assert_eq!(c_bob.decrypt_base64(&enc_ssid)?, "DIRECT-vv-123456");
        assert_eq!(c_bob.decrypt_base64(&enc_psk)?, "a1b2c3d4");
        assert!(alice.derive_cipher("not-valid-base64!!!").is_err());
        Ok(())
    }

    #[test]
    fn generates_distinct_ephemeral_tls_certs() -> Result<()> {
        let id1 = generate_ephemeral_tls_identity()?;
        let id2 = generate_ephemeral_tls_identity()?;
        assert_eq!(id1.fingerprint_sha256.len(), 64);
        assert_ne!(id1.fingerprint_sha256, id2.fingerprint_sha256);
        Ok(())
    }
}
