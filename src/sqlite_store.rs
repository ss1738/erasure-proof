//! 3-way physically isolated SQLite storage backend.
//!
//! Splits persistence into three separate SQLite databases:
//! 1. `data.db` — App/Backup ciphertexts, vaults, and attestations (safe in 7-year WORM backups).
//! 2. `keystore.db` — Ephemeral KEK-wrapped DEKs & signing key (mode `0600`, EXCLUDED from WORM backups).
//!    Hardened with `PRAGMA secure_delete = ON`, `PRAGMA synchronous = FULL`, and safe
//!    WAL-truncate + mode-switch `VACUUM` compaction on shred so deleted DEKs do not linger in `-wal`.
//! 3. `ledger.db` — Immutable WORM audit ledger with `BEFORE UPDATE` and `BEFORE DELETE`
//!    SQLite abort triggers protecting `events` and `timestamp_anchors` from tampering.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::attestation::ErasureAttestation;
use crate::crypto_shred::{CryptoShredError, SealedPayload, WrappedSecret};
use crate::epoch_root::{self, EpochKey};
use crate::ledger::{DispositionEvent, DispositionLedger, TimestampAnchor};
use crate::store::{ErasureStore, StoreError};
use crate::vault::RetentionVault;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlitePaths {
    pub dir: PathBuf,
    pub data_db: PathBuf,
    pub keystore_db: PathBuf,
    pub ledger_db: PathBuf,
    /// Optional epoch key file (see `epoch_root`). Must be on storage with no history.
    pub epoch_root: Option<PathBuf>,
}

impl SqlitePaths {
    /// Separate subdirectories (`data/`, `keystore/`, `ledger/`) allow each tier
    /// (and its `-wal`/`-shm` sidecar files) to live on its own physical mount/volume.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref().to_path_buf();
        Self {
            data_db: dir.join("data").join("data.db"),
            keystore_db: dir.join("keystore").join("keystore.db"),
            ledger_db: dir.join("ledger").join("ledger.db"),
            epoch_root: None,
            dir,
        }
    }

    pub fn with_epoch_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.epoch_root = Some(path.into());
        self
    }

    /// True if any of the three databases is present.
    pub fn any_exists(&self) -> bool {
        self.data_db.exists() || self.keystore_db.exists() || self.ledger_db.exists()
    }
}

fn db_err(err: rusqlite::Error) -> StoreError {
    StoreError::Io(std::io::Error::other(err.to_string()))
}

fn set_mode_0600(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn open_data_db(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(path).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS vaults (id TEXT PRIMARY KEY, json TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS attestations (id TEXT PRIMARY KEY, json TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS payloads (id TEXT PRIMARY KEY, json TEXT NOT NULL);
         INSERT OR REPLACE INTO meta (key, value) VALUES ('store_role', 'app-backup-ciphertexts');",
    )
    .map_err(db_err)?;
    Ok(conn)
}

fn open_keystore_db(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(path).map_err(db_err)?;
    set_mode_0600(path)?;
    conn.execute_batch(
        "PRAGMA secure_delete = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS signing_key (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS wrapped_deks (vault_id TEXT PRIMARY KEY, json TEXT NOT NULL);
         INSERT OR REPLACE INTO meta (key, value) VALUES ('store_role', 'ephemeral-keystore');
         INSERT OR REPLACE INTO meta (key, value) VALUES ('backup_policy', 'DO_NOT_BACKUP_TO_WORM');",
    )
    .map_err(db_err)?;
    set_mode_0600(path)?;
    Ok(conn)
}

fn open_ledger_db(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(path).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS events (
             leaf_index INTEGER PRIMARY KEY,
             event_json TEXT NOT NULL,
             leaf_hash_hex TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS timestamp_anchors (
             id INTEGER PRIMARY KEY,
             anchor_json TEXT NOT NULL
         );
         CREATE TRIGGER IF NOT EXISTS events_no_update
         BEFORE UPDATE ON events
         BEGIN
             SELECT RAISE(ABORT, 'ledger is append-only WORM: UPDATE forbidden');
         END;
         CREATE TRIGGER IF NOT EXISTS events_no_delete
         BEFORE DELETE ON events
         BEGIN
             SELECT RAISE(ABORT, 'ledger is append-only WORM: DELETE forbidden');
         END;
         CREATE TRIGGER IF NOT EXISTS anchors_no_update
         BEFORE UPDATE ON timestamp_anchors
         BEGIN
             SELECT RAISE(ABORT, 'ledger is append-only WORM: UPDATE forbidden');
         END;
         CREATE TRIGGER IF NOT EXISTS anchors_no_delete
         BEFORE DELETE ON timestamp_anchors
         BEGIN
             SELECT RAISE(ABORT, 'ledger is append-only WORM: DELETE forbidden');
         END;
         INSERT OR REPLACE INTO meta (key, value) VALUES ('store_role', 'immutable-audit-ledger');
         INSERT OR REPLACE INTO meta (key, value) VALUES ('backup_policy', 'WORM_ARCHIVE_FOREVER');",
    )
    .map_err(db_err)?;
    Ok(conn)
}

/// Open an existing ledger without modifying it, so auditors can read archived copies.
fn open_ledger_read_only(path: &Path) -> Result<Connection, StoreError> {
    if !path.exists() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("audit ledger not found: {}", path.display()),
        )));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let conn = Connection::open_with_flags(path, flags).map_err(db_err)?;
    let probe = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0));
    let Err(err) = probe else {
        return Ok(conn);
    };
    // WAL databases need a writable directory unless opened as immutable, which is
    // only correct when there are no uncheckpointed frames to miss.
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    if fs::metadata(wal).is_ok_and(|m| m.len() > 0) {
        return Err(db_err(err));
    }
    let escaped = path
        .to_string_lossy()
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    Connection::open_with_flags(format!("file:{escaped}?immutable=1"), flags).map_err(db_err)
}

/// Safely scrub freed pages AND WAL frames from `keystore.db`.
/// Switching `journal_mode = DELETE` around `VACUUM` avoids mirroring the
/// entire database into `-wal` during vacuuming. `temp_store = MEMORY` keeps
/// VACUUM's working copy of the wrapped DEKs off disk.
pub fn compact_and_scrub_keystore(path: &Path) -> Result<(), StoreError> {
    let conn = Connection::open(path).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA synchronous = FULL;
         PRAGMA wal_checkpoint(TRUNCATE);
         PRAGMA journal_mode = DELETE;
         VACUUM;
         PRAGMA journal_mode = WAL;",
    )
    .map_err(db_err)?;
    set_mode_0600(path)?;
    Ok(())
}

/// Persist an `ErasureStore` into the 3-way isolated SQLite layout.
/// Ledger rows are appended strictly monotonically so existing WORM rows are never modified.
///
/// The ledger goes first: if a crash follows, loading reconciles the keystore
/// against it. The other order could destroy a DEK and lose the evidence.
pub fn save_sqlite_store(store: &ErasureStore, paths: &SqlitePaths) -> Result<(), StoreError> {
    for p in [&paths.data_db, &paths.keystore_db, &paths.ledger_db] {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    append_ledger(store, &paths.ledger_db)?;
    save_keystore_db(store, &paths.keystore_db, paths.epoch_root.as_deref())?;
    save_data_db(store, &paths.data_db)
}

/// Read one text column, in the order given by `sql`.
fn read_column(conn: &Connection, sql: &str) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    let rows = stmt.query_map([], |r| r.get(0)).map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Append new events and anchors, refusing if the rows already on disk are not a
/// prefix of this store's ledger (another process wrote since it was loaded).
fn append_ledger(store: &ErasureStore, ledger_db: &Path) -> Result<(), StoreError> {
    let mut conn = open_ledger_db(ledger_db)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_err)?;

    let events = store.ledger.events();
    let hashes: Vec<String> = events.iter().map(|(_, hash)| hex::encode(hash)).collect();
    let anchors = store
        .ledger
        .timestamp_anchors
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?;
    let saved_hashes = read_column(&tx, "SELECT leaf_hash_hex FROM events ORDER BY leaf_index")?;
    let saved_anchors = read_column(&tx, "SELECT anchor_json FROM timestamp_anchors ORDER BY id")?;
    if !hashes.starts_with(&saved_hashes) || !anchors.starts_with(&saved_anchors) {
        return Err(StoreError::LedgerConflict);
    }

    if let Some(pk) = store.ledger.controller_pubkey {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('controller_pubkey', ?1)",
            params![hex::encode(pk)],
        )
        .map_err(db_err)?;
    }
    for (idx, (event, _)) in events.iter().enumerate().skip(saved_hashes.len()) {
        tx.execute(
            "INSERT INTO events (leaf_index, event_json, leaf_hash_hex) VALUES (?1, ?2, ?3)",
            params![idx as i64, serde_json::to_string(event)?, hashes[idx]],
        )
        .map_err(db_err)?;
    }
    for (idx, anchor) in anchors.iter().enumerate().skip(saved_anchors.len()) {
        tx.execute(
            "INSERT INTO timestamp_anchors (id, anchor_json) VALUES (?1, ?2)",
            params![idx as i64, anchor],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)
}

fn save_data_db(store: &ErasureStore, data_db: &Path) -> Result<(), StoreError> {
    let mut conn = open_data_db(data_db)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_err)?;
    sync_table(&tx, "vaults", &store.vaults)?;
    sync_table(&tx, "attestations", &store.attestations)?;

    // A payload never changes after sealing, so comparing IDs is enough.
    let saved: BTreeSet<String> = read_column(&tx, "SELECT id FROM payloads")?.into_iter().collect();
    for id in saved.iter().filter(|id| !store.payloads.contains_key(*id)) {
        tx.execute("DELETE FROM payloads WHERE id = ?1", params![id]).map_err(db_err)?;
    }
    for (id, payload) in store.payloads.iter().filter(|(id, _)| !saved.contains(*id)) {
        tx.execute(
            "INSERT INTO payloads (id, json) VALUES (?1, ?2)",
            params![id, serde_json::to_string(payload)?],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)
}

/// Make an `(id, json)` table equal to `rows`, writing only what differs.
fn sync_table<T: Serialize>(
    conn: &Connection,
    table: &str,
    rows: &BTreeMap<String, T>,
) -> Result<(), StoreError> {
    let mut saved: BTreeMap<String, String> = {
        let mut stmt = conn.prepare(&format!("SELECT id, json FROM {table}")).map_err(db_err)?;
        let found = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db_err)?;
        found.collect::<Result<_, _>>().map_err(db_err)?
    };
    for (id, row) in rows {
        let json = serde_json::to_string(row)?;
        if saved.remove(id).as_ref() != Some(&json) {
            conn.execute(
                &format!("INSERT OR REPLACE INTO {table} (id, json) VALUES (?1, ?2)"),
                params![id, json],
            )
            .map_err(db_err)?;
        }
    }
    for id in saved.keys() {
        conn.execute(&format!("DELETE FROM {table} WHERE id = ?1"), params![id])
            .map_err(db_err)?;
    }
    Ok(())
}

/// Write the keystore, detecting deletions so freed pages and the WAL get scrubbed.
///
/// With an epoch root, any deletion also moves the surviving entries to a new epoch
/// key and destroys the old one, so earlier copies of this database become unreadable.
fn save_keystore_db(
    store: &ErasureStore,
    keystore_db: &Path,
    epoch_root: Option<&Path>,
) -> Result<(), StoreError> {
    let mut deleted_any = false;
    {
        let mut conn = open_keystore_db(keystore_db)?;
        // Immediate: the epoch file is only ever changed while holding this lock.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let existing_ids: BTreeSet<String> =
            read_column(&tx, "SELECT vault_id FROM wrapped_deks")?.into_iter().collect();
        let erasing = existing_ids.iter().any(|id| !store.wrapped_deks.contains_key(id));
        let current = current_epoch(&tx)?
            .map(|epoch| epoch_root::key_for(epoch_root, &epoch))
            .transpose()?;
        let (epoch_key, new_epoch) = match (epoch_root, current) {
            (None, _) => (None, false),
            (Some(_), Some(key)) if !erasing => (Some(key), false),
            (Some(path), current) => {
                // Keys we cannot match may belong to another store: never overwrite them.
                if current.is_none() && !epoch_root::read_keys(path)?.is_empty() {
                    return Err(StoreError::EpochRootInUse);
                }
                let next = EpochKey::generate();
                // Hold both until the commit, so a crash on either side loses nothing.
                let held: Vec<_> = current.into_iter().chain([next.clone()]).collect();
                epoch_root::write_keys(path, &held)?;
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('epoch', ?1)",
                    params![next.id()],
                )
                .map_err(db_err)?;
                (Some(next), true)
            }
        };
        let sk_json = serde_json::to_string(
            store
                .wrapped_signing_key
                .as_ref()
                .ok_or(CryptoShredError::DecryptFailed)?,
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO signing_key (id, json) VALUES (1, ?1)",
            params![sk_json],
        )
        .map_err(db_err)?;

        for old_id in &existing_ids {
            if !store.wrapped_deks.contains_key(old_id) {
                tx.execute("DELETE FROM wrapped_deks WHERE vault_id = ?1", params![old_id])
                    .map_err(db_err)?;
                deleted_any = true;
            }
        }
        // A wrapped DEK never changes, so existing rows only need rewriting for a new epoch.
        for (vid, wrapped) in &store.wrapped_deks {
            if !new_epoch && existing_ids.contains(vid) {
                continue;
            }
            let mut entry = serde_json::to_string(wrapped)?;
            if let Some(key) = &epoch_key {
                entry = key.seal(vid, entry.as_bytes())?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO wrapped_deks (vault_id, json) VALUES (?1, ?2)",
                params![vid, entry],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        set_mode_0600(keystore_db)?;
        retire_old_epochs(&mut conn, epoch_root)?;
    }
    if deleted_any {
        compact_and_scrub_keystore(keystore_db)?;
    }
    Ok(())
}

fn current_epoch(conn: &Connection) -> Result<Option<String>, StoreError> {
    conn.query_row("SELECT value FROM meta WHERE key = 'epoch'", [], |r| r.get(0))
        .optional()
        .map_err(db_err)
}

/// Destroy every epoch key except the one the committed keystore uses. Re-reads the
/// epoch under the write lock, so it can never drop a key another writer just added.
fn retire_old_epochs(conn: &mut Connection, epoch_root: Option<&Path>) -> Result<(), StoreError> {
    let Some(path) = epoch_root else { return Ok(()) };
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_err)?;
    if let Some(epoch) = current_epoch(&tx)? {
        let keys = epoch_root::read_keys(path)?;
        if keys.len() > 1 {
            epoch_root::write_keys(path, &[epoch_root::key_for(Some(path), &epoch)?])?;
        }
    }
    tx.commit().map_err(db_err)
}

/// Load ONLY the WORM audit ledger from `ledger.db` (no KEK, no keystore required).
pub fn load_sqlite_audit_ledger(ledger_db: &Path) -> Result<DispositionLedger, StoreError> {
    let conn = open_ledger_read_only(ledger_db)?;
    let mut ledger = DispositionLedger::new();

    if let Some(pk_hex) = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'controller_pubkey'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(db_err)?
    {
        let decoded = hex::decode(pk_hex).map_err(|_| CryptoShredError::DecryptFailed)?;
        if let Ok(arr) = <[u8; 32]>::try_from(decoded.as_slice()) {
            ledger.controller_pubkey = Some(arr);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT leaf_index, event_json, leaf_hash_hex FROM events ORDER BY leaf_index ASC")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?;
        for row in rows {
            let (leaf_index, json, hash_hex) = row.map_err(db_err)?;
            let event: DispositionEvent = serde_json::from_str(&json)?;
            let mut leaf_hash = [0u8; 32];
            hex::decode_to_slice(&hash_hex, &mut leaf_hash)
                .map_err(|_| StoreError::LedgerTampered)?;
            if leaf_index != ledger.len() as i64 || !ledger.restore(event, leaf_hash) {
                return Err(StoreError::LedgerTampered);
            }
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT anchor_json FROM timestamp_anchors ORDER BY id ASC")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_err)?;
        for row in rows {
            let json = row.map_err(db_err)?;
            let anchor: TimestampAnchor = serde_json::from_str(&json)?;
            ledger.record_anchor(anchor);
        }
    }

    Ok(ledger)
}

/// Load the 3-way SQLite store and reconcile `keystore.db` against `ledger.db`
/// to block backup-restore DEK resurrection.
pub fn load_sqlite_store(paths: &SqlitePaths, kek: [u8; 32]) -> Result<ErasureStore, StoreError> {
    let ledger = load_sqlite_audit_ledger(&paths.ledger_db)?;
    if !paths.keystore_db.exists() {
        return Err(StoreError::KeystoreMissing);
    }
    // Opening a missing database would create an empty one and hide the loss.
    if !paths.data_db.exists() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("data store not found: {}", paths.data_db.display()),
        )));
    }

    let mut vaults = BTreeMap::new();
    let mut attestations = BTreeMap::new();
    let mut payloads = BTreeMap::new();
    {
        let conn = open_data_db(&paths.data_db)?;
        let mut stmt = conn
            .prepare("SELECT id, json FROM vaults")
            .map_err(db_err)?;
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?
        {
            let (id, json) = row.map_err(db_err)?;
            vaults.insert(id, serde_json::from_str::<RetentionVault>(&json)?);
        }

        let mut stmt = conn
            .prepare("SELECT id, json FROM attestations")
            .map_err(db_err)?;
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?
        {
            let (id, json) = row.map_err(db_err)?;
            attestations.insert(id, serde_json::from_str::<ErasureAttestation>(&json)?);
        }

        let mut stmt = conn
            .prepare("SELECT id, json FROM payloads")
            .map_err(db_err)?;
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?
        {
            let (id, json) = row.map_err(db_err)?;
            payloads.insert(id, serde_json::from_str::<SealedPayload>(&json)?);
        }
    }

    let (wrapped_signing_key, wrapped_deks) = {
        let mut conn = open_keystore_db(&paths.keystore_db)?;
        let epoch_key = current_epoch(&conn)?
            .map(|epoch| epoch_root::key_for(paths.epoch_root.as_deref(), &epoch))
            .transpose()?;
        // Finish a rotation that a crash interrupted.
        retire_old_epochs(&mut conn, paths.epoch_root.as_deref())?;
        let sk_json: String = conn
            .query_row("SELECT json FROM signing_key WHERE id = 1", [], |r| r.get(0))
            .map_err(db_err)?;
        let sk: WrappedSecret = serde_json::from_str(&sk_json)?;
        let mut deks = BTreeMap::new();
        let mut stmt = conn
            .prepare("SELECT vault_id, json FROM wrapped_deks")
            .map_err(db_err)?;
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?
        {
            let (vid, json) = row.map_err(db_err)?;
            let wrapped: WrappedSecret = match &epoch_key {
                Some(key) => serde_json::from_slice(&key.open(&vid, &json)?)?,
                None => serde_json::from_str(&json)?,
            };
            deks.insert(vid, wrapped);
        }
        (sk, deks)
    };

    let mut store = ErasureStore::from_parts(
        kek,
        wrapped_signing_key,
        ledger,
        vaults,
        attestations,
        payloads,
        wrapped_deks,
    )?;

    // Anti-resurrection reconciliation against WORM ledger.db
    let scrubbed = store.reconcile_tombstones();
    if !scrubbed.is_empty() {
        // Delete the rows as a normal erasure would, including the epoch change.
        save_keystore_db(&store, &paths.keystore_db, paths.epoch_root.as_deref())?;
    }

    Ok(store)
}

/// Strict SQLite loader that fails with `ResurrectionBlocked` if any shredded
/// vault's DEK was still present in a restored `keystore.db` snapshot.
pub fn load_sqlite_store_strict(
    paths: &SqlitePaths,
    kek: [u8; 32],
) -> Result<ErasureStore, StoreError> {
    let store = load_sqlite_store(paths, kek)?;
    if !store.resurrections_blocked.is_empty() {
        return Err(StoreError::ResurrectionBlocked(
            store.resurrections_blocked.join(", "),
        ));
    }
    Ok(store)
}
