//! 3-way split persistence separating:
//! 1. App/Backup store (`<state>.json`) — ciphertexts, vaults, attestations (safe in 7-year WORM backups)
//! 2. Ephemeral Keystore (`<state>.keystore.json`, mode `0600`) — KEK-wrapped DEKs & signing key (EXCLUDED from WORM backups)
//! 3. Immutable Audit Ledger (`<state>.ledger.json`) — BLAKE3 MMR, disposition events, public key, timestamp anchors (WORM-archived forever)
//!
//! On load, the ephemeral keystore is reconciled against the immutable audit
//! ledger so restoring a stale keystore backup can never resurrect shredded DEKs.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::attestation::{
    AttestationError, ErasureAttestation, NegativeProof, ObligationBasis, PostShredVerification,
    SanitizationMethod,
};
use crate::crypto_shred::{
    blind_subject, commit_ciphertext, decrypt_with_dek, encrypt_with_new_dek, unwrap_secret, wrap_secret,
    CryptoShredError, DataEncryptionKey, SealedPayload, WrappedSecret,
};
use crate::ledger::{DispositionCertificate, DispositionEvent, DispositionLedger};
use crate::vault::{LawfulBasis, RetentionVault, SealVaultParams, ShredTrigger, VaultError};

const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault not found: {0}")]
    VaultNotFound(String),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("attestation error: {0}")]
    Attestation(#[from] AttestationError),
    #[error("crypto-shred error: {0}")]
    Crypto(#[from] CryptoShredError),
    #[error("failed to issue disposition certificate")]
    CertificateIssueFailed,
    #[error("ephemeral keystore missing (all DEKs permanently unavailable)")]
    KeystoreMissing,
    #[error("backup resurrection blocked: shredded vault DEKs found in keystore: {0}")]
    ResurrectionBlocked(String),
    #[error("vault ID already used: {0} (IDs are single-use, even after shredding)")]
    VaultIdInUse(String),
    #[error("retention period has ended for vault: {0}")]
    RetentionExpired(String),
    #[error("this keystore is protected by an epoch file; pass its path with --epoch-root")]
    EpochRootRequired,
    #[error("the epoch key for this keystore was destroyed or is missing: a keystore copy from before an erasure cannot be opened")]
    EpochRetired,
    #[error("the epoch file already holds a key that this keystore does not use; choose a new path")]
    EpochRootInUse,
    #[error("erasure of vault {0} is approved and waiting for a legal hold; only hold access is allowed")]
    ErasurePending(String),
    #[error("vault {0} has no active legal hold named {1}")]
    HoldNotFound(String, String),
    #[error("vault {0} is already shredded")]
    AlreadyShredded(String),
    #[error("derived vault {0} requires dual-control approval; use request-shred and approve-shred")]
    DerivedVaultNeedsApproval(String),
    #[error("hold ID must be 1-128 characters with no control characters")]
    InvalidHoldId,
    #[error("ledger failed its integrity check: an event does not match its recorded hash")]
    LedgerTampered,
    #[error("ledger on disk was changed by another process; reload before writing")]
    LedgerConflict,
}

/// Physical file locations for the 3-way split store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePaths {
    pub data_path: PathBuf,
    pub keystore_path: PathBuf,
    pub ledger_path: PathBuf,
}

impl StorePaths {
    pub fn from_base(state_path: &Path) -> Self {
        Self {
            data_path: state_path.to_path_buf(),
            keystore_path: keystore_path_for(state_path),
            ledger_path: ledger_path_for(state_path),
        }
    }

    /// True if any of the three files is present.
    pub fn any_exists(&self) -> bool {
        self.data_path.exists() || self.keystore_path.exists() || self.ledger_path.exists()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealPolicy {
    pub lawful_basis: LawfulBasis,
    pub obligation_basis: ObligationBasis,
    pub require_dual_control: bool,
    pub require_dsar_ticket: bool,
}

impl Default for SealPolicy {
    fn default() -> Self {
        Self {
            lawful_basis: LawfulBasis::Consent,
            obligation_basis: ObligationBasis::Iso27001,
            require_dual_control: false,
            require_dsar_ticket: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct DataStoreFile {
    #[serde(default = "schema_v2")]
    schema_version: u32,
    #[serde(default = "role_data")]
    store_role: String,
    vaults: BTreeMap<String, RetentionVault>,
    attestations: BTreeMap<String, ErasureAttestation>,
    payloads: BTreeMap<String, SealedPayload>,
}

#[derive(Serialize, Deserialize)]
struct KeystoreFile {
    #[serde(default = "schema_v2")]
    schema_version: u32,
    #[serde(default = "role_keystore")]
    store_role: String,
    #[serde(default = "policy_never_backup")]
    backup_policy: String,
    wrapped_signing_key: WrappedSecret,
    wrapped_deks: BTreeMap<String, WrappedSecret>,
}

#[derive(Serialize, Deserialize)]
struct LedgerFile {
    #[serde(default = "schema_v2")]
    schema_version: u32,
    #[serde(default = "role_ledger")]
    store_role: String,
    #[serde(default = "policy_worm_archive")]
    backup_policy: String,
    ledger: DispositionLedger,
}

/// Legacy v1/v2-partial payload used solely for backwards-compatible migration on load.
#[derive(Deserialize)]
struct LegacyDataFile {
    ledger: DispositionLedger,
    vaults: BTreeMap<String, RetentionVault>,
    attestations: BTreeMap<String, ErasureAttestation>,
    payloads: BTreeMap<String, SealedPayload>,
    /// v0.1 kept its keystore in the same file.
    #[serde(default)]
    wrapped_signing_key: Option<WrappedSecret>,
    #[serde(default)]
    wrapped_deks: BTreeMap<String, WrappedSecret>,
}

fn schema_v2() -> u32 {
    SCHEMA_VERSION
}
fn role_data() -> String {
    "app-backup-ciphertexts".into()
}
fn role_keystore() -> String {
    "ephemeral-keystore".into()
}
fn role_ledger() -> String {
    "immutable-audit-ledger".into()
}
fn policy_never_backup() -> String {
    "DO_NOT_BACKUP_TO_WORM".into()
}
fn policy_worm_archive() -> String {
    "WORM_ARCHIVE_FOREVER".into()
}

pub struct ErasureStore {
    kek: [u8; 32],
    pub wrapped_signing_key: Option<WrappedSecret>,
    pub ledger: DispositionLedger,
    pub vaults: BTreeMap<String, RetentionVault>,
    pub attestations: BTreeMap<String, ErasureAttestation>,
    pub payloads: BTreeMap<String, SealedPayload>,
    /// Stored strictly inside the isolated ephemeral keystore file.
    pub wrapped_deks: BTreeMap<String, WrappedSecret>,
    /// Vault IDs whose DEKs were detected in a restored keystore backup despite
    /// already being shredded in the WORM audit ledger — scrubbed immediately on load.
    pub resurrections_blocked: Vec<String>,
}

impl Drop for ErasureStore {
    fn drop(&mut self) {
        self.kek.zeroize();
    }
}

pub fn keystore_path_for(state_path: &Path) -> PathBuf {
    let name = match state_path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) => format!("{stem}.keystore.json"),
        None => {
            let mut n = state_path
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| "erasure-store".into());
            n.push_str(".keystore.json");
            n
        }
    };
    state_path.with_file_name(name)
}

pub fn ledger_path_for(state_path: &Path) -> PathBuf {
    let name = match state_path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) => format!("{stem}.ledger.json"),
        None => {
            let mut n = state_path
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| "erasure-store".into());
            n.push_str(".ledger.json");
            n
        }
    };
    state_path.with_file_name(name)
}

fn write_atomic(path: &Path, bytes: &[u8], restrict_perms: bool) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".into());
    let nonce: u32 = rand::random();
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{nonce:08x}", std::process::id()));

    {
        let mut f = File::create(&tmp)?;
        #[cfg(unix)]
        if restrict_perms {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    fs::rename(&tmp, path)?;

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }

    Ok(())
}

fn zeroize_wrapped(mut w: WrappedSecret) {
    w.ciphertext.zeroize();
    w.nonce.zeroize();
    if let Some(salt) = w.subject_salt {
        zeroize_wrapped(*salt);
    }
}

impl ErasureStore {
    pub fn new_with_kek(kek: [u8; 32]) -> Result<Self, StoreError> {
        let mut sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk);
        let signing_key = SigningKey::from_bytes(&sk);
        let pubkey = signing_key.verifying_key().to_bytes();
        let wrapped_signing_key = wrap_secret(&kek, &sk)?;
        sk.zeroize();

        let mut ledger = DispositionLedger::new();
        ledger.controller_pubkey = Some(pubkey);

        Ok(Self {
            kek,
            wrapped_signing_key: Some(wrapped_signing_key),
            ledger,
            vaults: BTreeMap::new(),
            attestations: BTreeMap::new(),
            payloads: BTreeMap::new(),
            wrapped_deks: BTreeMap::new(),
            resurrections_blocked: Vec::new(),
        })
    }

    /// Reconstruct an `ErasureStore` from pre-loaded components (used by storage backends).
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        kek: [u8; 32],
        wrapped_signing_key: WrappedSecret,
        ledger: DispositionLedger,
        vaults: BTreeMap<String, RetentionVault>,
        attestations: BTreeMap<String, ErasureAttestation>,
        payloads: BTreeMap<String, SealedPayload>,
        wrapped_deks: BTreeMap<String, WrappedSecret>,
    ) -> Result<Self, StoreError> {
        let mut store = Self {
            kek,
            wrapped_signing_key: Some(wrapped_signing_key),
            ledger,
            vaults,
            attestations,
            payloads,
            wrapped_deks,
            resurrections_blocked: Vec::new(),
        };
        let pubkey = store.controller_id()?;
        if store.ledger.controller_pubkey.is_none() {
            store.ledger.controller_pubkey = Some(pubkey);
        }
        Ok(store)
    }

    pub fn load(path: &Path, kek: [u8; 32]) -> Result<Self, StoreError> {
        Self::load_from_paths(&StorePaths::from_base(path), kek)
    }

    /// Load the 3-way split store from explicit physical paths.
    /// Reconciles the ephemeral keystore against the immutable audit ledger
    /// and immediately scrubs any resurrected DEKs from stale backups.
    pub fn load_from_paths(paths: &StorePaths, kek: [u8; 32]) -> Result<Self, StoreError> {
        let data_bytes = fs::read(&paths.data_path)?;
        let mut embedded_keystore = None;
        let (ledger, vaults, attestations, payloads) = if paths.ledger_path.exists() {
            let data: DataStoreFile = serde_json::from_slice(&data_bytes)?;
            let ledger_bytes = fs::read(&paths.ledger_path)?;
            let lf: LedgerFile = serde_json::from_slice(&ledger_bytes)?;
            (lf.ledger, data.vaults, data.attestations, data.payloads)
        } else {
            // Backwards-compatible migration from pre-split data+ledger JSON file.
            let legacy: LegacyDataFile = serde_json::from_slice(&data_bytes)?;
            embedded_keystore = legacy
                .wrapped_signing_key
                .map(|key| (key, legacy.wrapped_deks));
            (legacy.ledger, legacy.vaults, legacy.attestations, legacy.payloads)
        };
        if !ledger.verify_integrity() {
            return Err(StoreError::LedgerTampered);
        }

        let (wrapped_signing_key, wrapped_deks) = if paths.keystore_path.exists() {
            let ks_bytes = fs::read(&paths.keystore_path)?;
            let ks: KeystoreFile = serde_json::from_slice(&ks_bytes)?;
            (ks.wrapped_signing_key, ks.wrapped_deks)
        } else {
            embedded_keystore.ok_or(StoreError::KeystoreMissing)?
        };

        // Fails fast if the KEK is wrong and backfills the ledger pubkey if migrating.
        let mut store = Self::from_parts(
            kek,
            wrapped_signing_key,
            ledger,
            vaults,
            attestations,
            payloads,
            wrapped_deks,
        )?;
        store.reconcile_tombstones();
        Ok(store)
    }

    /// Load the 3-way split store in strict mode, returning `ResurrectionBlocked`
    /// if a stale keystore backup still holds any previously shredded DEK.
    pub fn load_strict(paths: &StorePaths, kek: [u8; 32]) -> Result<Self, StoreError> {
        let store = Self::load_from_paths(paths, kek)?;
        if !store.resurrections_blocked.is_empty() {
            return Err(StoreError::ResurrectionBlocked(
                store.resurrections_blocked.join(", "),
            ));
        }
        Ok(store)
    }

    /// Load ONLY the WORM audit ledger directly from a ledger path or legacy base path.
    /// Useful for independent auditors verifying certificates after keystore destruction.
    pub fn load_audit_ledger(path: &Path) -> Result<DispositionLedger, StoreError> {
        let ledger_path = ledger_path_for(path);
        let candidate = if ledger_path.exists() {
            ledger_path
        } else {
            path.to_path_buf()
        };
        let bytes = fs::read(&candidate)?;
        // A v0.1 data file also parses as `LedgerFile`, which ignores the other fields.
        let file: LedgerFile = serde_json::from_slice(&bytes)?;
        if !file.ledger.verify_integrity() {
            return Err(StoreError::LedgerTampered);
        }
        Ok(file.ledger)
    }

    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        self.save_to_paths(&StorePaths::from_base(path))
    }

    /// Persist all three physically isolated stores, each written atomically with `fsync`.
    ///
    /// The ledger goes first: if a crash follows, loading reconciles the keystore
    /// against it. The other order could destroy a DEK and lose the evidence.
    pub fn save_to_paths(&self, paths: &StorePaths) -> Result<(), StoreError> {
        // 1. Immutable Audit Ledger (WORM-archived forever — ZERO DEKs, ZERO ciphertexts).
        if paths.ledger_path.exists() {
            let on_disk: LedgerFile = serde_json::from_slice(&fs::read(&paths.ledger_path)?)?;
            if !self.ledger.extends(&on_disk.ledger) {
                return Err(StoreError::LedgerConflict);
            }
        }
        let ledger_file = LedgerFile {
            schema_version: SCHEMA_VERSION,
            store_role: role_ledger(),
            backup_policy: policy_worm_archive(),
            ledger: serde_json::from_slice(&serde_json::to_vec(&self.ledger)?)?,
        };
        let ledger_bytes = serde_json::to_vec_pretty(&ledger_file)?;
        write_atomic(&paths.ledger_path, &ledger_bytes, false)?;

        // 2. Ephemeral Keystore (mode 0600 — EXCLUDED from WORM backups).
        self.save_keystore(&paths.keystore_path)?;

        // 3. App/Backup store (ciphertexts, vaults, attestations — ZERO keys, ZERO ledger).
        let data_file = DataStoreFile {
            schema_version: SCHEMA_VERSION,
            store_role: role_data(),
            vaults: self.vaults.clone(),
            attestations: self.attestations.clone(),
            payloads: self.payloads.clone(),
        };
        let data_bytes = serde_json::to_vec_pretty(&data_file)?;
        write_atomic(&paths.data_path, &data_bytes, false)
    }

    /// Persist only the ephemeral keystore (e.g., immediately after scrubbing resurrected keys).
    pub fn save_keystore(&self, path: &Path) -> Result<(), StoreError> {
        let ks = KeystoreFile {
            schema_version: SCHEMA_VERSION,
            store_role: role_keystore(),
            backup_policy: policy_never_backup(),
            wrapped_signing_key: self
                .wrapped_signing_key
                .clone()
                .ok_or(CryptoShredError::DecryptFailed)?,
            wrapped_deks: self.wrapped_deks.clone(),
        };
        let ks_bytes = serde_json::to_vec_pretty(&ks)?;
        write_atomic(path, &ks_bytes, true)
    }

    pub fn signing_key(&self) -> Result<SigningKey, StoreError> {
        let wrapped = self
            .wrapped_signing_key
            .as_ref()
            .ok_or(CryptoShredError::DecryptFailed)?;
        let mut sk_bytes = unwrap_secret(&self.kek, wrapped)?;
        let arr: [u8; 32] = sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoShredError::DecryptFailed)?;
        sk_bytes.zeroize();
        Ok(SigningKey::from_bytes(&arr))
    }

    pub fn controller_id(&self) -> Result<[u8; 32], StoreError> {
        Ok(self.signing_key()?.verifying_key().to_bytes())
    }

    /// Seal a vault with a caller-provided `(SealedPayload, WrappedSecret)` so external
    /// KMS providers (Vault Transit / AWS KMS) can wrap the DEK asynchronously.
    pub fn seal_record_with_wrapped_dek(
        &mut self,
        vault_id: impl Into<String>,
        subject_ref: [u8; 32],
        policy: SealPolicy,
        payload: SealedPayload,
        mut wrapped_dek: WrappedSecret,
        window: (u64, u64),
    ) -> Result<DispositionCertificate, StoreError> {
        let (now, expires_at) = window;
        let vault_id = vault_id.into();
        if self.vaults.contains_key(&vault_id) || self.ledger.contains_vault(&vault_id) {
            return Err(StoreError::VaultIdInUse(vault_id));
        }
        let controller = self.controller_id()?;
        let ct_commitment = payload.ct_commitment;

        // The ledger is permanent and subjects are guessable (emails, user IDs), so it
        // only ever sees a salted reference whose salt is destroyed with the DEK.
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        wrapped_dek.subject_salt = Some(Box::new(wrap_secret(&self.kek, &salt)?));
        let subject_ref = blind_subject(&salt, &subject_ref);
        salt.zeroize();

        let mut vault = RetentionVault::new(&vault_id, controller);
        vault.seal(
            controller,
            SealVaultParams {
                ct_commitment,
                subject_ref,
                lawful_basis: policy.lawful_basis,
                obligation_basis: policy.obligation_basis,
                require_dual_control: policy.require_dual_control,
                require_dsar_ticket: policy.require_dsar_ticket,
                now,
                expires_at,
            },
        )?;

        let pos = self.ledger.record(DispositionEvent::VaultSealed {
            vault_id: vault_id.clone(),
            ct_commitment,
            subject_ref,
            lawful_basis: policy.lawful_basis,
            sealed_at: now,
            expires_at,
        })?;

        self.vaults.insert(vault_id.clone(), vault);
        self.payloads.insert(vault_id.clone(), payload);
        self.wrapped_deks.insert(vault_id, wrapped_dek);

        let sk = self.signing_key()?;
        self.ledger
            .issue_signed_certificate(pos.leaf_index, &sk)
            .ok_or(StoreError::CertificateIssueFailed)
    }

    /// How `actor` is written to the ledger for this vault: the blinded reference if
    /// they are its data subject, otherwise unchanged.
    fn actor_ref(&self, vault_id: &str, actor: [u8; 32]) -> Result<[u8; 32], StoreError> {
        let blinded = self.subject_ref_for(vault_id, actor)?;
        let subject = self.vaults.get(vault_id).and_then(|v| v.subject_ref);
        Ok(if subject == Some(blinded) { blinded } else { actor })
    }

    /// The reference under which `subject` appears for this vault. Records sealed
    /// before salting, and shredded ones, have no salt and return `subject` unchanged.
    fn subject_ref_for(&self, vault_id: &str, subject: [u8; 32]) -> Result<[u8; 32], StoreError> {
        let Some(wrapped) = self
            .wrapped_deks
            .get(vault_id)
            .and_then(|dek| dek.subject_salt.as_deref())
        else {
            return Ok(subject);
        };
        let mut raw = unwrap_secret(&self.kek, wrapped)?;
        let mut salt: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoShredError::DecryptFailed)?;
        raw.zeroize();
        let blinded = blind_subject(&salt, &subject);
        salt.zeroize();
        Ok(blinded)
    }

    /// Clone ciphertext payload + wrapped DEK for async external KMS unwrapping.
    pub fn get_payload_and_wrapped_dek(
        &self,
        vault_id: &str,
    ) -> Result<(SealedPayload, WrappedSecret), StoreError> {
        let payload = self
            .payloads
            .get(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?
            .clone();
        let wrapped_dek = self
            .wrapped_deks
            .get(vault_id)
            .ok_or(CryptoShredError::KeyShredded)?
            .clone();
        Ok((payload, wrapped_dek))
    }

    /// Encrypt plaintext with a fresh DEK, wrap DEK under KEK, seal vault, and log to MMR.
    pub fn seal_record(
        &mut self,
        vault_id: impl Into<String>,
        subject_ref: [u8; 32],
        policy: SealPolicy,
        plaintext: &[u8],
        window: (u64, u64),
    ) -> Result<DispositionCertificate, StoreError> {
        let (payload, dek) = encrypt_with_new_dek(plaintext)?;
        let wrapped_dek = wrap_secret(&self.kek, &dek.key)?;
        dek.shred();
        self.seal_record_with_wrapped_dek(vault_id, subject_ref, policy, payload, wrapped_dek, window)
    }

    /// Attach parent vault IDs for LinEra-style cascading lineage erasure.
    pub fn set_parent_ids(&mut self, vault_id: &str, parent_ids: Vec<String>) -> Result<(), StoreError> {
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        vault.parent_ids = parent_ids;
        Ok(())
    }

    /// Explicitly reconcile the ephemeral keystore against the immutable audit ledger,
    /// scrubbing and returning any vault IDs whose DEKs survived a stale backup restore.
    pub fn reconcile_tombstones(&mut self) -> Vec<String> {
        let mut scrubbed = Vec::new();
        for vid in self.ledger.shredded_vault_ids() {
            // The data file can lag the ledger after a crash or a restored backup.
            if let Some(vault) = self.vaults.get_mut(&vid).filter(|v| !v.evaporated) {
                vault.expiry_forced = true;
                vault.pending_shred = None;
            }
            if let Some(stale) = self.wrapped_deks.remove(&vid) {
                zeroize_wrapped(stale);
                scrubbed.push(vid.clone());
                if !self.resurrections_blocked.contains(&vid) {
                    self.resurrections_blocked.push(vid);
                }
            }
        }
        scrubbed
    }

    /// Every vault derived from `root_vault_id` through `parent_ids`, at any depth.
    fn descendants(&self, root_vault_id: &str) -> Vec<String> {
        let mut queue = vec![root_vault_id];
        let mut visited = std::collections::BTreeSet::from([root_vault_id]);
        let mut found = Vec::new();
        while let Some(parent) = queue.pop() {
            for (vid, vault) in &self.vaults {
                if vault.parent_ids.iter().any(|p| p == parent) && visited.insert(vid) {
                    queue.push(vid);
                    found.push(vid.clone());
                }
            }
        }
        found
    }

    /// True while a vault still has a key and no approved erasure is waiting for it.
    fn is_erasable(&self, vault_id: &str) -> bool {
        self.wrapped_deks.contains_key(vault_id)
            && self.ledger.erasure_state(vault_id).deferred.is_none()
    }

    /// Cascade crypto-shredding to all descendant vaults of `root_vault_id`.
    pub fn cascade_shred_descendants(
        &mut self,
        root_vault_id: &str,
        dsar_ticket_id: Option<String>,
        requested_by: Option<[u8; 32]>,
        approved_by: Option<[u8; 32]>,
        now: u64,
    ) -> Result<Vec<DispositionCertificate>, StoreError> {
        let mut certs = Vec::new();
        for child_id in self.descendants(root_vault_id) {
            if !self.is_erasable(&child_id) {
                continue;
            }
            let (ct_commitment, subject_ref, obligation_basis) = {
                let v = self
                    .vaults
                    .get_mut(&child_id)
                    .ok_or_else(|| StoreError::VaultNotFound(child_id.clone()))?;
                v.expiry_forced = true;
                (
                    v.ct_commitment.ok_or(VaultError::NotSealed)?,
                    v.subject_ref.ok_or(VaultError::NotSealed)?,
                    v.obligation_basis,
                )
            };
            let trigger = ShredTrigger {
                vault_id: child_id.clone(),
                ct_commitment,
                subject_ref,
                obligation_basis,
                dsar_ticket_id: dsar_ticket_id.clone(),
                requested_by,
                approved_by,
                reason: crate::vault::ShredReason::ConsentWithdrawn,
                triggered_at: now,
            };
            certs.push(self.record_shred_and_issue_cert("lineage-shred", &child_id, trigger, now)?);
        }
        Ok(certs)
    }

    /// Cascade from a vault that was just shredded, reusing the ticket and operators
    /// recorded in its certificate.
    pub fn cascade_from_certificate(
        &mut self,
        root_vault_id: &str,
        cert: &DispositionCertificate,
        now: u64,
    ) -> Result<Vec<DispositionCertificate>, StoreError> {
        let (ticket, requested_by, approved_by) = match &cert.event {
            DispositionEvent::ErasureAttested {
                dsar_ticket_id,
                requested_by,
                approved_by,
                ..
            } => (dsar_ticket_id.clone(), *requested_by, *approved_by),
            DispositionEvent::ErasureDeferred { trigger, .. } => (
                trigger.dsar_ticket_id.clone(),
                trigger.requested_by,
                trigger.approved_by,
            ),
            _ => (None, None, None),
        };
        self.cascade_shred_descendants(root_vault_id, ticket, requested_by, approved_by, now)
    }

    /// Refuse ordinary access to a record whose retention period has ended (even if
    /// the sweep has not shredded it yet) or whose approved erasure awaits a hold.
    pub fn ensure_within_retention(&self, vault_id: &str, now: u64) -> Result<(), StoreError> {
        if self.ledger.erasure_state(vault_id).deferred.is_some() {
            return Err(StoreError::ErasurePending(vault_id.to_string()));
        }
        match self.vaults.get(vault_id).and_then(|v| v.expires_at) {
            Some(expires_at) if now >= expires_at => {
                Err(StoreError::RetentionExpired(vault_id.to_string()))
            }
            _ => Ok(()),
        }
    }

    /// Block destruction of a vault's key until the hold is released.
    pub fn place_hold(&mut self, vault_id: &str, hold_id: &str, now: u64) -> Result<(), StoreError> {
        let hold_id = hold_id.trim();
        if hold_id.is_empty() || hold_id.len() > 128 || hold_id.chars().any(char::is_control) {
            return Err(StoreError::InvalidHoldId);
        }
        if !self.vaults.contains_key(vault_id) {
            return Err(StoreError::VaultNotFound(vault_id.to_string()));
        }
        let state = self.ledger.erasure_state(vault_id);
        if state.shredded {
            return Err(StoreError::AlreadyShredded(vault_id.to_string()));
        }
        if !state.active_holds.contains(hold_id) {
            self.ledger.record(DispositionEvent::HoldPlaced {
                vault_id: vault_id.to_string(),
                hold_id: hold_id.to_string(),
                placed_at: now,
            })?;
        }
        Ok(())
    }

    /// Release a hold. If it was the last one and an erasure was waiting, the key is
    /// destroyed now and the certificate returned.
    pub fn release_hold(
        &mut self,
        vault_id: &str,
        hold_id: &str,
        now: u64,
    ) -> Result<Option<DispositionCertificate>, StoreError> {
        self.ensure_hold(vault_id, hold_id)?;
        self.ledger.record(DispositionEvent::HoldReleased {
            vault_id: vault_id.to_string(),
            hold_id: hold_id.trim().to_string(),
            released_at: now,
        })?;
        let state = self.ledger.erasure_state(vault_id);
        match state.deferred {
            Some(trigger) if state.active_holds.is_empty() => self
                .record_shred_and_issue_cert("hold-released", vault_id, trigger, now)
                .map(Some),
            _ => Ok(None),
        }
    }

    /// Log a read of held data. Call before decrypting under a hold.
    pub fn record_hold_access(
        &mut self,
        vault_id: &str,
        hold_id: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        self.ensure_hold(vault_id, hold_id)?;
        self.ledger.record(DispositionEvent::HoldAccessed {
            vault_id: vault_id.to_string(),
            hold_id: hold_id.trim().to_string(),
            accessed_at: now,
        })?;
        Ok(())
    }

    fn ensure_hold(&self, vault_id: &str, hold_id: &str) -> Result<(), StoreError> {
        if self.ledger.erasure_state(vault_id).active_holds.contains(hold_id.trim()) {
            Ok(())
        } else {
            Err(StoreError::HoldNotFound(vault_id.into(), hold_id.into()))
        }
    }

    /// Decrypt a sealed record if its wrapped DEK has not been shredded.
    pub fn decrypt_record(&self, vault_id: &str) -> Result<Vec<u8>, StoreError> {
        let payload = self
            .payloads
            .get(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let wrapped_dek = self
            .wrapped_deks
            .get(vault_id)
            .ok_or(CryptoShredError::KeyShredded)?;
        let mut raw = unwrap_secret(&self.kek, wrapped_dek)?;
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoShredError::DecryptFailed)?;
        raw.zeroize();
        let dek = DataEncryptionKey { key };
        Ok(decrypt_with_dek(payload, &dek)?)
    }

    /// Execute automated post-shred negative test proving the ciphertext is intact
    /// yet permanently unrecoverable without the destroyed DEK.
    fn run_post_shred_verification(&self, vault_id: &str, now: u64) -> PostShredVerification {
        let keystore_entry_absent = !self.wrapped_deks.contains_key(vault_id);
        let (ciphertext_intact, random_dek_rejected) = match self.payloads.get(vault_id) {
            Some(payload) => {
                let intact =
                    commit_ciphertext(&payload.nonce, &payload.ciphertext) == payload.ct_commitment;
                let random_dek = DataEncryptionKey::generate();
                let rejected = decrypt_with_dek(payload, &random_dek).is_err();
                (intact, rejected)
            }
            None => (false, false),
        };
        let (decrypt_returned_key_shredded, probe_error) = match self.decrypt_record(vault_id) {
            Err(StoreError::Crypto(CryptoShredError::KeyShredded)) => {
                (true, CryptoShredError::KeyShredded.to_string())
            }
            Err(e) => (false, e.to_string()),
            Ok(_) => (false, "UNEXPECTED: decrypt succeeded after shred".into()),
        };

        PostShredVerification {
            verified_at: now,
            ciphertext_intact,
            keystore_entry_absent,
            decrypt_returned_key_shredded,
            random_dek_rejected,
            probe_error,
        }
    }

    /// Every key destruction goes through here, so this is where holds are enforced.
    fn record_shred_and_issue_cert(
        &mut self,
        attestation_prefix: &str,
        vault_id: &str,
        trigger: ShredTrigger,
        now: u64,
    ) -> Result<DispositionCertificate, StoreError> {
        let state = self.ledger.erasure_state(vault_id);
        if let Some(miss) = state.unrecorded_miss(vault_id, now) {
            self.ledger.record(DispositionEvent::ObligationMissed(miss))?;
        }
        if !state.active_holds.is_empty() {
            let pos = self.ledger.record(DispositionEvent::ErasureDeferred {
                trigger,
                held_by: state.active_holds.into_iter().collect(),
                deferred_at: now,
            })?;
            let sk = self.signing_key()?;
            return self
                .ledger
                .issue_signed_certificate(pos.leaf_index, &sk)
                .ok_or(StoreError::CertificateIssueFailed);
        }

        if let Some(removed) = self.wrapped_deks.remove(vault_id) {
            zeroize_wrapped(removed);
        }

        let verification = self.run_post_shred_verification(vault_id, now);

        self.ledger.record(DispositionEvent::ShredTriggered {
            vault_id: trigger.vault_id,
            ct_commitment: trigger.ct_commitment,
            subject_ref: trigger.subject_ref,
            dsar_ticket_id: trigger.dsar_ticket_id.clone(),
            requested_by: trigger.requested_by,
            approved_by: trigger.approved_by,
            reason: trigger.reason,
            triggered_at: now,
        })?;

        let pos = self.ledger.record(DispositionEvent::ErasureAttested {
            attestation_id: format!("{attestation_prefix}-{vault_id}"),
            data_commitment: trigger.ct_commitment,
            subject_ref: trigger.subject_ref,
            obligation_basis: trigger.obligation_basis,
            method: SanitizationMethod::CryptoShred,
            dsar_ticket_id: trigger.dsar_ticket_id,
            requested_by: trigger.requested_by,
            approved_by: trigger.approved_by,
            verification_code: if verification.passed() { 1 } else { 0 },
            post_shred_verification: Some(verification),
            attested_at: now,
        })?;

        let sk = self.signing_key()?;
        self.ledger
            .issue_signed_certificate(pos.leaf_index, &sk)
            .ok_or(StoreError::CertificateIssueFailed)
    }

    /// Single-step consent withdrawal (when dual-control is disabled).
    pub fn withdraw_and_shred(
        &mut self,
        vault_id: &str,
        caller: [u8; 32],
        dsar_ticket_id: Option<String>,
        now: u64,
    ) -> Result<DispositionCertificate, StoreError> {
        let caller = self.actor_ref(vault_id, caller)?;
        // Withdrawal also erases derived vaults, so one person must not reach a protected one.
        if let Some(protected) = self
            .descendants(vault_id)
            .into_iter()
            .find(|id| self.vaults[id].require_dual_control && self.is_erasable(id))
        {
            return Err(StoreError::DerivedVaultNeedsApproval(protected));
        }
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let trigger = vault.withdraw_consent(caller, dsar_ticket_id, now)?;
        self.record_shred_and_issue_cert("shred", vault_id, trigger, now)
    }

    /// Dual-control step 1: submit a shred request tied to a DSAR ticket ID, due within
    /// the default response time of the vault's obligation basis.
    pub fn request_shred(
        &mut self,
        vault_id: &str,
        requester: [u8; 32],
        dsar_ticket_id: Option<String>,
        now: u64,
    ) -> Result<u64, StoreError> {
        self.request_shred_within(vault_id, requester, dsar_ticket_id, now, None)
    }

    /// As `request_shred`, with an explicit response time. Returns the due date.
    pub fn request_shred_within(
        &mut self,
        vault_id: &str,
        requester: [u8; 32],
        dsar_ticket_id: Option<String>,
        now: u64,
        days: Option<u32>,
    ) -> Result<u64, StoreError> {
        let requester = self.actor_ref(vault_id, requester)?;
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        vault.request_shred(requester, dsar_ticket_id, now)?;
        let days = days.map_or(vault.obligation_basis.response_days(), u64::from);
        let due_at = now.saturating_add(days * 86_400);
        self.ledger.record(DispositionEvent::ErasureRequested {
            vault_id: vault_id.to_string(),
            ct_commitment: vault.ct_commitment.ok_or(VaultError::NotSealed)?,
            subject_ref: vault.subject_ref.ok_or(VaultError::NotSealed)?,
            obligation_basis: vault.obligation_basis,
            dsar_ticket_id: vault
                .pending_shred
                .as_ref()
                .and_then(|p| p.dsar_ticket_id.clone()),
            requested_at: now,
            due_at,
        })?;
        Ok(due_at)
    }

    /// Dual-control cancel: clear a pending shred request without destroying the DEK.
    /// The cancellation stays on record.
    pub fn cancel_shred(
        &mut self,
        vault_id: &str,
        now: u64,
    ) -> Result<crate::vault::PendingShredRequest, StoreError> {
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let cancelled = vault.cancel_shred()?;
        if let Some(miss) = self.ledger.erasure_state(vault_id).unrecorded_miss(vault_id, now) {
            self.ledger.record(DispositionEvent::ObligationMissed(miss))?;
        }
        self.ledger.record(DispositionEvent::ErasureRequestCancelled {
            vault_id: vault_id.to_string(),
            dsar_ticket_id: cancelled.dsar_ticket_id.clone(),
            cancelled_at: now,
        })?;
        Ok(cancelled)
    }

    /// Dual-control step 2: distinct approver authorizes DEK destruction.
    pub fn approve_shred(
        &mut self,
        vault_id: &str,
        approver: [u8; 32],
        now: u64,
    ) -> Result<DispositionCertificate, StoreError> {
        let approver = self.actor_ref(vault_id, approver)?;
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let trigger = vault.approve_shred(approver, now)?;
        self.record_shred_and_issue_cert("shred", vault_id, trigger, now)
    }

    /// Sweep all vaults and open attestations against `now`.
    pub fn check_deadlines(&mut self, now: u64) -> Result<Vec<DispositionCertificate>, StoreError> {
        let mut issued = Vec::new();
        let sk = self.signing_key()?;

        let states = self.ledger.erasure_states();
        for (vault_id, state) in &states {
            if let Some(miss) = state.unrecorded_miss(vault_id, now) {
                let pos = self.ledger.record(DispositionEvent::ObligationMissed(miss))?;
                issued.extend(self.ledger.issue_signed_certificate(pos.leaf_index, &sk));
            }
        }

        // Withdrawn vaults were already shredded and attested, or await a hold.
        let vault_ids: Vec<String> = self
            .vaults
            .keys()
            .filter(|vid| !states.get(*vid).is_some_and(|s| s.shredded || s.deferred.is_some()))
            .cloned()
            .collect();
        for vid in vault_ids {
            if let Some(trigger) = self
                .vaults
                .get_mut(&vid)
                .and_then(|v| v.evaluate_deadline(now))
            {
                let cert = self.record_shred_and_issue_cert("deadline", &vid, trigger, now)?;
                issued.push(cert);
            }
        }

        let att_ids: Vec<String> = self.attestations.keys().cloned().collect();
        for aid in att_ids {
            if let Some(neg) = self
                .attestations
                .get_mut(&aid)
                .and_then(|a| a.check_deadline(now))
            {
                let pos = self
                    .ledger
                    .record(DispositionEvent::ObligationMissed(NegativeProof { ..neg }))?;
                if let Some(cert) = self.ledger.issue_signed_certificate(pos.leaf_index, &sk) {
                    issued.push(cert);
                }
            }
        }

        Ok(issued)
    }
}
