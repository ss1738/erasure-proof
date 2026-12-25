//! Envelope encryption (AES-256-GCM) and verifiable key destruction (crypto-shredding).
//!
//! Each sealed record gets a unique 256-bit Data Encryption Key (DEK).
//! Erasure = zeroizing and deleting the DEK, making the ciphertext
//! permanently mathematically unrecoverable without scanning/rewriting storage.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum CryptoShredError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed (wrong key or tampered ciphertext)")]
    DecryptFailed,
    #[error("DEK has already been shredded; data is permanently unrecoverable")]
    KeyShredded,
}

/// Sealed ciphertext + nonce + BLAKE3 commitment (contains zero plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedPayload {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub ct_commitment: [u8; 32],
}

/// Per-record 256-bit DEK, zeroized on drop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DataEncryptionKey {
    pub key: [u8; 32],
}

impl DataEncryptionKey {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self { key }
    }

    pub fn shred(mut self) {
        self.key.zeroize();
    }
}

/// Compute `blake3("erasure-proof:ct:v1\0" || nonce || ciphertext)`.
pub fn commit_ciphertext(nonce: &[u8; 12], ciphertext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"erasure-proof:ct:v1\0");
    hasher.update(nonce);
    hasher.update(ciphertext);
    *hasher.finalize().as_bytes()
}

/// Encrypt `plaintext` under a freshly generated 256-bit DEK.
pub fn encrypt_with_new_dek(
    plaintext: &[u8],
) -> Result<(SealedPayload, DataEncryptionKey), CryptoShredError> {
    let dek = DataEncryptionKey::generate();
    let cipher = Aes256Gcm::new_from_slice(&dek.key).map_err(|_| CryptoShredError::EncryptFailed)?;

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoShredError::EncryptFailed)?;
    let ct_commitment = commit_ciphertext(&nonce_bytes, &ciphertext);

    Ok((
        SealedPayload {
            ciphertext,
            nonce: nonce_bytes,
            ct_commitment,
        },
        dek,
    ))
}

/// Decrypt a `SealedPayload` using its `DataEncryptionKey`.
pub fn decrypt_with_dek(
    payload: &SealedPayload,
    dek: &DataEncryptionKey,
) -> Result<Vec<u8>, CryptoShredError> {
    if commit_ciphertext(&payload.nonce, &payload.ciphertext) != payload.ct_commitment {
        return Err(CryptoShredError::DecryptFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(&dek.key).map_err(|_| CryptoShredError::DecryptFailed)?;
    let nonce = Nonce::from_slice(&payload.nonce);
    cipher
        .decrypt(nonce, payload.ciphertext.as_ref())
        .map_err(|_| CryptoShredError::DecryptFailed)
}
