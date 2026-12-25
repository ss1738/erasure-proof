//! Makes erased keys unrecoverable from old keystore backups.
//!
//! Without this, a keystore backup taken before an erasure, plus the master key that
//! is still in use, brings the erased record back. Here every keystore entry is also
//! encrypted under a random epoch key. Each erasure re-encrypts the surviving entries
//! under a new epoch key and destroys the old one, so one 32-byte secret is all that
//! has to be destroyed, however many backups of the keystore exist.
//!
//! The epoch file must live on storage that keeps no history: no backups, snapshots
//! or versioning. Overwriting a file does not guarantee removal from flash media.
//! Losing the file loses every record.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Seek, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto_shred::CryptoShredError;
use crate::store::StoreError;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EpochKey([u8; 32]);

#[derive(Serialize, Deserialize)]
struct SealedEntry {
    epoch: String,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl EpochKey {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }

    /// Public name of this epoch. Reveals nothing useful about the key.
    pub fn id(&self) -> String {
        hex::encode(&blake3::derive_key("erasure-proof:epoch-id:v1", &self.0)[..16])
    }

    fn cipher(&self) -> Result<Aes256Gcm, CryptoShredError> {
        Aes256Gcm::new_from_slice(&self.0).map_err(|_| CryptoShredError::InvalidKek)
    }

    /// Encrypt one keystore entry, bound to its vault ID.
    pub fn seal(&self, vault_id: &str, entry: &[u8]) -> Result<String, StoreError> {
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .cipher()?
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: entry, aad: vault_id.as_bytes() },
            )
            .map_err(|_| CryptoShredError::EncryptFailed)?;
        Ok(serde_json::to_string(&SealedEntry { epoch: self.id(), nonce, ciphertext })?)
    }

    pub fn open(&self, vault_id: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let entry: SealedEntry = serde_json::from_str(sealed)?;
        let plain = self
            .cipher()?
            .decrypt(
                Nonce::from_slice(&entry.nonce),
                Payload { msg: &entry.ciphertext, aad: vault_id.as_bytes() },
            )
            .map_err(|_| CryptoShredError::DecryptFailed)?;
        Ok(Zeroizing::new(plain))
    }
}

/// Keys currently held. Normally one; two only while a rotation is in progress.
pub fn read_keys(path: &Path) -> Result<Vec<EpochKey>, StoreError> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&Zeroizing::new(bytes))?),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Atomically replace the held keys, then overwrite the previous file's contents.
pub fn write_keys(path: &Path, keys: &[EpochKey]) -> Result<(), StoreError> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let previous = OpenOptions::new().write(true).open(path).ok();

    let temp = path.with_extension("new");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temp)?;
    file.write_all(&Zeroizing::new(serde_json::to_vec(keys)?))?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;

    if let Some(mut old) = previous {
        let len = old.metadata()?.len() as usize;
        old.rewind()?;
        old.write_all(&vec![0u8; len])?;
        old.sync_all()?;
    }
    Ok(())
}

/// Find the key for `epoch`, or explain why the keystore cannot be opened.
pub fn key_for(path: Option<&Path>, epoch: &str) -> Result<EpochKey, StoreError> {
    let path = path.ok_or(StoreError::EpochRootRequired)?;
    read_keys(path)?
        .into_iter()
        .find(|key| key.id() == epoch)
        .ok_or(StoreError::EpochRetired)
}
