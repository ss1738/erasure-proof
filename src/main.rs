use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use erasure_proof::bundle_verify::verify_bundle;
use erasure_proof::{
    anchor_rekor, anchor_rfc3161, build_evidence_bundle, derive_kek,
    AuditorEvidenceBundle,
    load_sqlite_audit_ledger, load_sqlite_store, parse_operator_tokens, render_bundle_html,
    router, save_sqlite_store, verify_rfc3161_token_digest, AppState, AwsKmsProvider,
    DispositionCertificate, DispositionEvent, ErasureStore, KekProvider, LawfulBasis, LocalKekProvider,
    ObligationBasis, SealPolicy, SqlitePaths, StorePaths, VaultTransitProvider, WebhookConfig,
};

#[derive(Parser)]
#[command(
    name = "erasure-proof",
    about = "Verifiable global data-erasure & NIST SP 800-88 Rev. 2 crypto-shredding ledger"
)]
struct Cli {
    /// Base path for 3-way split persistence (data file; derives .keystore.json & .ledger.json)
    #[arg(long, default_value = "erasure-store.json")]
    state: PathBuf,

    /// Optional explicit path for the App/Backup ciphertext store
    #[arg(long, env = "ERASURE_DATA_STORE")]
    data_store: Option<PathBuf>,

    /// Optional explicit path for the Ephemeral Keystore (EXCLUDED from WORM backups)
    #[arg(long, env = "ERASURE_KEYSTORE")]
    keystore: Option<PathBuf>,

    /// Optional explicit path for the Immutable Audit Ledger (WORM-archived forever)
    #[arg(long, env = "ERASURE_LEDGER_STORE")]
    ledger_store: Option<PathBuf>,

    /// Use 3-way isolated SQLite storage (`data/`, `keystore/`, `ledger/`) in this directory
    #[arg(long, env = "ERASURE_SQLITE_DIR")]
    sqlite_dir: Option<PathBuf>,

    /// Epoch key file that makes erased keys unrecoverable from old keystore backups.
    /// Keep it on storage with no backups or snapshots. Losing it loses every record.
    #[arg(long, env = "ERASURE_EPOCH_ROOT", requires = "sqlite_dir")]
    epoch_root: Option<PathBuf>,

    /// Master KEK passphrase (or set ERASURE_KEK env var)
    #[arg(long, env = "ERASURE_KEK")]
    kek: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    fn store_paths(&self) -> StorePaths {
        let base = StorePaths::from_base(&self.state);
        StorePaths {
            data_path: self.data_store.clone().unwrap_or(base.data_path),
            keystore_path: self.keystore.clone().unwrap_or(base.keystore_path),
            ledger_path: self.ledger_store.clone().unwrap_or(base.ledger_path),
        }
    }
}

#[derive(Clone, ValueEnum)]
enum BasisArg {
    Consent,
    Contract,
    LegalObligation,
    LegitimateInterest,
}

impl From<BasisArg> for LawfulBasis {
    fn from(b: BasisArg) -> Self {
        match b {
            BasisArg::Consent => LawfulBasis::Consent,
            BasisArg::Contract => LawfulBasis::Contract,
            BasisArg::LegalObligation => LawfulBasis::LegalObligation,
            BasisArg::LegitimateInterest => LawfulBasis::LegitimateInterest,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum ObligationArg {
    Gdpr,
    Ccpa,
    Nist,
    Dpdp,
    Lgpd,
    Hipaa,
    Pipeda,
    Pdpa,
    Appi,
    Iso27001,
}

impl From<ObligationArg> for ObligationBasis {
    fn from(o: ObligationArg) -> Self {
        match o {
            ObligationArg::Gdpr => ObligationBasis::GdprArt17,
            ObligationArg::Ccpa => ObligationBasis::CcpaAb1008,
            ObligationArg::Nist => ObligationBasis::NistProgram,
            ObligationArg::Dpdp => ObligationBasis::DpdpAct,
            ObligationArg::Lgpd => ObligationBasis::LgpdArt16,
            ObligationArg::Hipaa => ObligationBasis::Hipaa,
            ObligationArg::Pipeda => ObligationBasis::PipedaCanada,
            ObligationArg::Pdpa => ObligationBasis::PdpaSingapore,
            ObligationArg::Appi => ObligationBasis::AppiJapan,
            ObligationArg::Iso27001 => ObligationBasis::Iso27001,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum KmsProviderArg {
    LocalHyok,
    VaultTransit,
    AwsKms,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new 3-way split store (data, ephemeral keystore, WORM ledger)
    Init,
    /// Seal & encrypt a record with a fresh 256-bit DEK
    Seal {
        #[arg(long)]
        id: String,
        #[arg(long)]
        subject: String,
        #[arg(long, value_enum, default_value_t = BasisArg::Consent)]
        basis: BasisArg,
        /// Global privacy / disposition framework
        #[arg(long, value_enum, default_value_t = ObligationArg::Iso27001)]
        obligation: ObligationArg,
        /// Require 2-of-N dual-control approval before shredding
        #[arg(long, default_value_t = false)]
        require_dual_control: bool,
        /// Require a non-empty DSAR ticket ID for erasure
        #[arg(long, default_value_t = false)]
        require_dsar_ticket: bool,
        /// Retention TTL in seconds
        #[arg(long)]
        ttl: u64,
        /// Plaintext string to encrypt
        #[arg(long)]
        data: String,
        /// Optional output path for signed certificate JSON
        #[arg(long)]
        cert_out: Option<PathBuf>,
    },
    /// Decrypt a sealed record (fails if DEK was shredded)
    Decrypt {
        #[arg(long)]
        id: String,
        /// Read the record under this legal hold (the access is written to the ledger)
        #[arg(long)]
        hold_id: Option<String>,
    },
    /// Withdraw consent & crypto-shred the DEK, issuing a signed NIST 800-88 Rev. 2 cert
    Withdraw {
        #[arg(long)]
        id: String,
        /// Caller: "controller" or subject identifier
        #[arg(long, default_value = "controller")]
        by: String,
        /// Optional DSAR ticket ID (e.g. GDPR-2026-0412)
        #[arg(long)]
        dsar_ticket: Option<String>,
        #[arg(long)]
        cert_out: Option<PathBuf>,
    },
    /// Dual-control step 1: submit a shred request bound to a DSAR ticket ID
    RequestShred {
        #[arg(long)]
        id: String,
        #[arg(long)]
        requester: String,
        #[arg(long)]
        dsar_ticket: Option<String>,
        /// Days to complete the erasure (default depends on the obligation basis)
        #[arg(long)]
        due_in_days: Option<u32>,
    },
    /// Place a legal hold: the key cannot be destroyed until it is released
    PlaceHold {
        #[arg(long)]
        id: String,
        #[arg(long)]
        hold_id: String,
    },
    /// Release a legal hold, completing any erasure that was waiting for it
    ReleaseHold {
        #[arg(long)]
        id: String,
        #[arg(long)]
        hold_id: String,
    },
    /// Dual-control step 2: distinct approver authorizes DEK destruction
    ApproveShred {
        #[arg(long)]
        id: String,
        #[arg(long)]
        approver: String,
        #[arg(long)]
        cert_out: Option<PathBuf>,
    },
    /// Cancel a pending dual-control shred request
    CancelShred {
        #[arg(long)]
        id: String,
    },
    /// Reconcile ephemeral keystore against WORM audit ledger to block backup resurrection
    ReconcileTombstones {
        /// Exit non-zero if any resurrected keys were detected & scrubbed
        #[arg(long, default_value_t = false)]
        strict: bool,
    },
    /// Sweep expired vaults & lapsed obligations
    CheckDeadlines {
        /// Override current unix epoch seconds (defaults to wall-clock)
        #[arg(long)]
        now: Option<u64>,
    },
    /// Batch-anchor current BLAKE3 MMR root to an RFC 3161 TSA or Sigstore Rekor
    Anchor {
        #[arg(long, env = "ERASURE_TSA_URL")]
        tsa_url: Option<String>,
        #[arg(long, env = "ERASURE_REKOR_URL")]
        rekor_url: Option<String>,
    },
    /// Export a self-contained zero-PII Auditor Evidence Bundle (works even without keystore!)
    ExportBundle {
        /// Output path for JSON bundle (defaults to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional output path for printable HTML report
        #[arg(long)]
        html: Option<PathBuf>,
        /// Filter certificates to a specific DSAR ticket ID
        #[arg(long)]
        dsar_ticket: Option<String>,
    },
    /// Verify an evidence bundle offline, recomputing its totals and checks
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        /// Controller public key (hex) obtained separately from the bundle
        #[arg(long)]
        pubkey: Option<String>,
        /// Earlier full bundle, to show that history was not rewritten since
        #[arg(long)]
        previous: Option<PathBuf>,
    },
    /// Print current MMR root hex
    Root,
    /// Verify a signed DispositionCertificate JSON against an MMR root
    Verify {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        root: String,
        /// Also verify any embedded RFC 3161 token digest against the anchored root
        #[arg(long, default_value_t = false)]
        verify_anchor: bool,
    },
    /// Run the HTTP API sidecar
    Serve(Box<ServeArgs>),
}

#[derive(clap::Args)]
struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,
    /// Legacy single Bearer API token
    #[arg(long, env = "ERASURE_API_TOKEN")]
    api_token: Option<String>,
    /// One token per operator, with roles: "alice=requester:tok1,bob=approver+auditor:tok2".
    /// Roles: app, requester, approver, holds, auditor, scheduler. No role means no limits.
    #[arg(long, env = "ERASURE_APPROVER_TOKENS")]
    approver_tokens: Option<String>,
    /// Enforce mandatory dsar_ticket_id on all new vaults
    #[arg(long, env = "ERASURE_REQUIRE_DSAR_TICKET", default_value_t = false)]
    require_dsar_ticket: bool,
    /// External KEK provider mode
    #[arg(long, value_enum, env = "ERASURE_KMS_PROVIDER", default_value_t = KmsProviderArg::LocalHyok)]
    kms_provider: KmsProviderArg,
    /// HashiCorp Vault / OpenBao address (when --kms-provider vault-transit)
    #[arg(long, env = "VAULT_ADDR")]
    vault_addr: Option<String>,
    #[arg(long, env = "VAULT_TOKEN")]
    vault_token: Option<String>,
    #[arg(long, env = "VAULT_TRANSIT_MOUNT", default_value = "transit")]
    vault_mount: String,
    #[arg(long, env = "VAULT_TRANSIT_KEY")]
    vault_key: Option<String>,
    /// AWS KMS key ID/ARN and region (when --kms-provider aws-kms)
    #[arg(long, env = "AWS_KMS_KEY_ID")]
    aws_kms_key_id: Option<String>,
    #[arg(long, env = "AWS_REGION", default_value = "us-east-1")]
    aws_region: String,
    /// External RFC 3161 TSA endpoint for POST /anchor
    #[arg(long, env = "ERASURE_TSA_URL")]
    tsa_url: Option<String>,
    /// External Sigstore Rekor endpoint for POST /anchor
    #[arg(long, env = "ERASURE_REKOR_URL")]
    rekor_url: Option<String>,
    /// Automatically batch-anchor mmr_root to configured TSA/Rekor after each shred
    #[arg(long, env = "ERASURE_AUTO_ANCHOR", default_value_t = false)]
    auto_anchor: bool,
    /// Signed event webhook destination (on_shred_triggered, on_obligation_missed)
    #[arg(long, env = "ERASURE_WEBHOOK_URL")]
    webhook_url: Option<String>,
    #[arg(long, env = "ERASURE_WEBHOOK_SECRET")]
    webhook_secret: Option<String>,
    /// Explicitly allow unauthenticated HTTP access (for local dev only)
    #[arg(long, default_value_t = false)]
    allow_unauthenticated: bool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn subject_hash(subject: &str) -> [u8; 32] {
    *blake3::hash(subject.as_bytes()).as_bytes()
}

fn require_kek(kek: Option<String>) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let secret = kek.ok_or("missing master KEK: pass --kek or set ERASURE_KEK")?;
    if secret.len() < 12 {
        return Err("ERASURE_KEK must be at least 12 characters".into());
    }
    Ok(derive_kek(&secret))
}

fn store_exists(paths: &StorePaths, sqlite: Option<&SqlitePaths>) -> bool {
    sqlite.map_or_else(|| paths.any_exists(), SqlitePaths::any_exists)
}

/// Compose and Kubernetes pass unset variables as empty strings.
fn non_blank(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn load_any(
    paths: &StorePaths,
    sqlite: Option<&SqlitePaths>,
    kek: [u8; 32],
) -> Result<ErasureStore, Box<dyn std::error::Error>> {
    if let Some(sp) = sqlite {
        Ok(load_sqlite_store(sp, kek)?)
    } else {
        Ok(ErasureStore::load_from_paths(paths, kek)?)
    }
}

fn save_any(
    store: &ErasureStore,
    paths: &StorePaths,
    sqlite: Option<&SqlitePaths>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(sp) = sqlite {
        Ok(save_sqlite_store(store, sp)?)
    } else {
        Ok(store.save_to_paths(paths)?)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let paths = cli.store_paths();
    let sqlite_paths = cli.sqlite_dir.as_ref().map(|dir| SqlitePaths {
        epoch_root: cli.epoch_root.clone(),
        ..SqlitePaths::in_dir(dir)
    });
    let sqlite_ref = sqlite_paths.as_ref();

    match cli.command {
        Commands::Init => {
            let kek = require_kek(cli.kek)?;
            if store_exists(&paths, sqlite_ref) {
                return Err("a store already exists here; refusing to overwrite its keys".into());
            }
            let store = ErasureStore::new_with_kek(kek)?;
            save_any(&store, &paths, sqlite_ref)?;
            if let Some(sp) = sqlite_ref {
                println!(
                    "initialized 3-way SQLite store:\n  data={}\n  keystore={} (0600, secure_delete=ON, DO_NOT_BACKUP_TO_WORM)\n  ledger={} (WORM triggers)\n  controller={}",
                    sp.data_db.display(),
                    sp.keystore_db.display(),
                    sp.ledger_db.display(),
                    hex::encode(store.controller_id()?)
                );
            } else {
                println!(
                    "initialized 3-way store:\n  data={}\n  keystore={} (0600, DO_NOT_BACKUP_TO_WORM)\n  ledger={} (WORM_ARCHIVE_FOREVER)\n  controller={}",
                    paths.data_path.display(),
                    paths.keystore_path.display(),
                    paths.ledger_path.display(),
                    hex::encode(store.controller_id()?)
                );
            }
        }
        Commands::Seal {
            id,
            subject,
            basis,
            obligation,
            require_dual_control,
            require_dsar_ticket,
            ttl,
            data,
            cert_out,
        } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let now = unix_now();
            let expires_at = now.checked_add(ttl).ok_or("--ttl is too large")?;
            let cert = store.seal_record(
                &id,
                subject_hash(&subject),
                SealPolicy {
                    lawful_basis: basis.into(),
                    obligation_basis: obligation.into(),
                    require_dual_control,
                    require_dsar_ticket,
                },
                data.as_bytes(),
                (now, expires_at),
            )?;
            save_any(&store, &paths, sqlite_ref)?;
            if let Some(out) = cert_out {
                fs::write(&out, serde_json::to_vec_pretty(&cert)?)?;
            }
            println!(
                "sealed vault={} | leaf={} | root={}",
                id,
                cert.position.leaf_index,
                hex::encode(store.ledger.root())
            );
        }
        Commands::Decrypt { id, hold_id } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            if let Some(hold_id) = hold_id {
                store.record_hold_access(&id, &hold_id, unix_now())?;
                save_any(&store, &paths, sqlite_ref)?;
            } else {
                store.ensure_within_retention(&id, unix_now())?;
            }
            let pt = store.decrypt_record(&id)?;
            println!("{}", String::from_utf8_lossy(&pt));
        }
        Commands::Withdraw {
            id,
            by,
            dsar_ticket,
            cert_out,
        } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let caller = if by == "controller" {
                store.controller_id()?
            } else {
                subject_hash(&by)
            };
            let now = unix_now();
            let cert = store.withdraw_and_shred(&id, caller, dsar_ticket, now)?;
            let cascaded = store.cascade_from_certificate(&id, &cert, now)?;
            save_any(&store, &paths, sqlite_ref)?;
            let json = serde_json::to_string_pretty(&cert)?;
            if let Some(out) = cert_out {
                fs::write(&out, &json)?;
            } else {
                println!("{json}");
            }
            let deferred = matches!(cert.event, DispositionEvent::ErasureDeferred { .. });
            eprintln!(
                "{} vault={} (+{} derived) | root={}",
                if deferred {
                    "erasure deferred by legal hold, key NOT destroyed:"
                } else {
                    "shredded DEK for"
                },
                id,
                cascaded.len(),
                hex::encode(store.ledger.root())
            );
        }
        Commands::PlaceHold { id, hold_id } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            store.place_hold(&id, &hold_id, unix_now())?;
            save_any(&store, &paths, sqlite_ref)?;
            println!("hold {hold_id} placed on vault={id}");
        }
        Commands::ReleaseHold { id, hold_id } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let cert = store.release_hold(&id, &hold_id, unix_now())?;
            save_any(&store, &paths, sqlite_ref)?;
            println!("hold {hold_id} released on vault={id}");
            if let Some(cert) = cert {
                println!("{}", serde_json::to_string_pretty(&cert)?);
                eprintln!("waiting erasure completed: shredded DEK for vault={id}");
            }
        }
        Commands::RequestShred {
            id,
            requester,
            dsar_ticket,
            due_in_days,
        } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let due_at = store.request_shred_within(
                &id,
                subject_hash(&requester),
                dsar_ticket,
                unix_now(),
                due_in_days,
            )?;
            save_any(&store, &paths, sqlite_ref)?;
            println!("pending_approval vault={id} requester={requester} due_at={due_at}");
        }
        Commands::ApproveShred {
            id,
            approver,
            cert_out,
        } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let now = unix_now();
            let cert = store.approve_shred(&id, subject_hash(&approver), now)?;
            store.cascade_from_certificate(&id, &cert, now)?;
            save_any(&store, &paths, sqlite_ref)?;
            let json = serde_json::to_string_pretty(&cert)?;
            if let Some(out) = cert_out {
                fs::write(&out, &json)?;
            } else {
                println!("{json}");
            }
        }
        Commands::CancelShred { id } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            store.cancel_shred(&id, unix_now())?;
            save_any(&store, &paths, sqlite_ref)?;
            println!("cancelled pending shred for vault={id}");
        }
        Commands::ReconcileTombstones { strict } => {
            let kek = require_kek(cli.kek)?;
            if !store_exists(&paths, sqlite_ref) {
                println!("no store yet: nothing to reconcile");
                return Ok(());
            }
            // Loading reconciles.
            let store = load_any(&paths, sqlite_ref, kek)?;
            let scrubbed = store.resurrections_blocked.clone();
            if !scrubbed.is_empty() {
                if sqlite_ref.is_none() {
                    store.save_keystore(&paths.keystore_path)?;
                }
                eprintln!(
                    "BLOCKED {} resurrected DEKs from stale keystore backup: {}",
                    scrubbed.len(),
                    scrubbed.join(", ")
                );
                if strict {
                    std::process::exit(2);
                }
            } else {
                println!("keystore clean: 0 resurrected DEKs detected against WORM ledger");
            }
        }
        Commands::CheckDeadlines { now } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            let certs = store.check_deadlines(now.unwrap_or_else(unix_now))?;
            save_any(&store, &paths, sqlite_ref)?;
            println!(
                "processed {} deadline events | root={}",
                certs.len(),
                hex::encode(store.ledger.root())
            );
        }
        Commands::Anchor { tsa_url, rekor_url } => {
            let kek = require_kek(cli.kek)?;
            let mut store = load_any(&paths, sqlite_ref, kek)?;
            if let (None, Some(url)) = (&tsa_url, &rekor_url) {
                if let Some(anchor) = store.ledger.rekor_anchor_for_root(url) {
                    println!("{}", serde_json::to_string_pretty(&anchor)?);
                    return Ok(());
                }
            }
            let root = store.ledger.root();
            let count = store.ledger.len() as u64;
            let signing_key = store.signing_key()?;
            let now = unix_now();
            let rt = tokio::runtime::Runtime::new()?;
            let anchor = rt.block_on(async move {
                if let Some(url) = tsa_url {
                    anchor_rfc3161(&url, root, count, now).await
                } else if let Some(url) = rekor_url {
                    anchor_rekor(&url, &signing_key, root, count, now).await
                } else {
                    Err(erasure_proof::TimestampError::Http(
                        "pass --tsa-url or --rekor-url".into(),
                    ))
                }
            })?;
            store.ledger.record_anchor(anchor.clone());
            save_any(&store, &paths, sqlite_ref)?;
            println!("{}", serde_json::to_string_pretty(&anchor)?);
        }
        Commands::VerifyBundle {
            bundle,
            pubkey,
            previous,
        } => {
            let bundle = serde_json::from_slice(&fs::read(bundle)?)?;
            let previous = previous
                .map(|path| -> Result<AuditorEvidenceBundle, Box<dyn std::error::Error>> {
                    Ok(serde_json::from_slice(&fs::read(path)?)?)
                })
                .transpose()?;
            let report = verify_bundle(&bundle, pubkey.as_deref(), previous.as_ref());
            for (label, lines) in [
                ("ok", &report.verified),
                ("PROBLEM", &report.problems),
                ("not checked", &report.not_checked),
            ] {
                for line in lines {
                    println!("{label}: {line}");
                }
            }
            if !report.passed() {
                std::process::exit(1);
            }
            println!("BUNDLE VERIFIED");
        }
        Commands::ExportBundle {
            out,
            html,
            dsar_ticket,
        } => {
            let ledger = if let Some(sp) = sqlite_ref {
                load_sqlite_audit_ledger(&sp.ledger_db)?
            } else {
                let target = if paths.ledger_path.exists() {
                    &paths.ledger_path
                } else {
                    &paths.data_path
                };
                ErasureStore::load_audit_ledger(target)?
            };
            let sk = if let Some(secret) = cli.kek.as_ref().filter(|s| s.len() >= 12) {
                load_any(&paths, sqlite_ref, derive_kek(secret))
                    .ok()
                    .and_then(|s| s.signing_key().ok())
            } else {
                None
            };
            let bundle = build_evidence_bundle(&ledger, sk.as_ref(), dsar_ticket, unix_now())?;
            let json = serde_json::to_string_pretty(&bundle)?;
            if let Some(path) = out {
                fs::write(&path, &json)?;
                println!(
                    "exported evidence bundle -> {} (certs={}, hash={})",
                    path.display(),
                    bundle.certificates.len(),
                    bundle.bundle_hash_blake3
                );
            } else {
                println!("{json}");
            }
            if let Some(html_path) = html {
                fs::write(&html_path, render_bundle_html(&bundle))?;
                println!("exported printable HTML report -> {}", html_path.display());
            }
        }
        Commands::Root => {
            let ledger = if let Some(sp) = sqlite_ref {
                load_sqlite_audit_ledger(&sp.ledger_db)?
            } else {
                let target = if paths.ledger_path.exists() {
                    &paths.ledger_path
                } else {
                    &paths.data_path
                };
                ErasureStore::load_audit_ledger(target)?
            };
            println!("{}", hex::encode(ledger.root()));
        }
        Commands::Verify {
            cert,
            root,
            verify_anchor,
        } => {
            let bytes = fs::read(&cert)?;
            let cert: DispositionCertificate = serde_json::from_slice(&bytes)?;
            let root_bytes: [u8; 32] = hex::decode(root.trim())?
                .try_into()
                .map_err(|_| "root must be 32-byte hex")?;
            if !cert.verify(&root_bytes) {
                eprintln!("INVALID certificate");
                std::process::exit(1);
            }
            if verify_anchor {
                if let Some(anchor) = &cert.timestamp_anchor {
                    if !cert.is_covered_by_anchor() {
                        eprintln!("INVALID: this event is not proven to be under the anchored root");
                        std::process::exit(1);
                    }
                    if let Some(tok_hex) = &anchor.token_der_hex {
                        verify_rfc3161_token_digest(tok_hex, &anchor.anchored_root)?;
                        println!(
                            "VALID RFC 3161 anchor imprint (gen_time={:?})",
                            anchor.gen_time_unix
                        );
                    } else {
                        println!(
                            "anchor present without DER token (provider={:?})",
                            anchor.provider
                        );
                    }
                } else {
                    eprintln!(
                        "INVALID: --verify-anchor requested but certificate has no timestamp_anchor"
                    );
                    std::process::exit(1);
                }
            }
            println!(
                "VALID certificate (v={}, leaf={}, mmr_size={})",
                cert.tool_version, cert.position.leaf_index, cert.position.mmr_size
            );
        }
        Commands::Serve(args) => {
            let ServeArgs {
                bind,
                api_token,
                approver_tokens,
                require_dsar_ticket,
                kms_provider,
                vault_addr,
                vault_token,
                vault_mount,
                vault_key,
                aws_kms_key_id,
                aws_region,
                tsa_url,
                rekor_url,
                auto_anchor,
                webhook_url,
                webhook_secret,
                allow_unauthenticated,
            } = *args;
            let api_token = non_blank(api_token);
            let approver_tokens = non_blank(approver_tokens);
            let tsa_url = non_blank(tsa_url);
            let rekor_url = non_blank(rekor_url);
            let webhook_url = non_blank(webhook_url);
            let webhook_secret = non_blank(webhook_secret);
            let is_loopback = bind.starts_with("127.0.0.1:") || bind.starts_with("[::1]:");
            let has_auth = api_token.is_some() || approver_tokens.is_some();
            if !is_loopback && !has_auth && !allow_unauthenticated {
                return Err(
                    "refusing to bind non-loopback address without --api-token / --approver-tokens"
                        .into(),
                );
            }
            let operator_map = match approver_tokens {
                Some(ref raw) => {
                    let map = parse_operator_tokens(raw)?;
                    if map.is_empty() {
                        return Err("--approver-tokens contains no name:token entries".into());
                    }
                    for op in map.values().filter(|op| op.roles.is_none()) {
                        eprintln!("WARNING: operator '{}' has no roles, so its token can do everything", op.name);
                    }
                    map
                }
                None => std::collections::BTreeMap::new(),
            };

            let kek = require_kek(cli.kek)?;
            let provider = match kms_provider {
                KmsProviderArg::LocalHyok => KekProvider::Local(LocalKekProvider { kek }),
                KmsProviderArg::VaultTransit => {
                    let addr = vault_addr.ok_or("VAULT_ADDR required for vault-transit")?;
                    let tok = vault_token.ok_or("VAULT_TOKEN required for vault-transit")?;
                    let key = vault_key.ok_or("VAULT_TRANSIT_KEY required for vault-transit")?;
                    KekProvider::VaultTransit(VaultTransitProvider::new(
                        addr,
                        tok,
                        vault_mount,
                        key,
                    )?)
                }
                KmsProviderArg::AwsKms => {
                    let key_id = aws_kms_key_id.ok_or("AWS_KMS_KEY_ID required for aws-kms")?;
                    let ak = std::env::var("AWS_ACCESS_KEY_ID")
                        .map_err(|_| "AWS_ACCESS_KEY_ID required for aws-kms")?;
                    let sk = std::env::var("AWS_SECRET_ACCESS_KEY")
                        .map_err(|_| "AWS_SECRET_ACCESS_KEY required for aws-kms")?;
                    let tok = std::env::var("AWS_SESSION_TOKEN").ok();
                    KekProvider::AwsKms(AwsKmsProvider::new(key_id, aws_region, ak, sk, tok, None)?)
                }
            };
            let hyok_info = provider.info();

            let store = if let Some(sp) = sqlite_ref {
                if sp.any_exists() {
                    let s = load_sqlite_store(sp, kek)?;
                    if !s.resurrections_blocked.is_empty() {
                        eprintln!(
                            "SECURITY: scrubbed {} resurrected DEKs from keystore.db on startup: {}",
                            s.resurrections_blocked.len(),
                            s.resurrections_blocked.join(", ")
                        );
                    }
                    s
                } else {
                    let s = ErasureStore::new_with_kek(kek)?;
                    save_sqlite_store(&s, sp)?;
                    s
                }
            } else if paths.any_exists() {
                let s = ErasureStore::load_from_paths(&paths, kek)?;
                if !s.resurrections_blocked.is_empty() {
                    eprintln!(
                        "SECURITY: scrubbed {} resurrected DEKs on startup: {}",
                        s.resurrections_blocked.len(),
                        s.resurrections_blocked.join(", ")
                    );
                    s.save_keystore(&paths.keystore_path)?;
                }
                s
            } else {
                let s = ErasureStore::new_with_kek(kek)?;
                s.save_to_paths(&paths)?;
                s
            };

            let mut state = AppState::with_paths(store, paths, api_token);
            state.operator_tokens = operator_map;
            state.require_dsar_ticket = require_dsar_ticket;
            state.hyok_info = hyok_info;
            state.kek_provider = Some(Arc::new(provider));
            state.tsa_url = tsa_url;
            state.rekor_url = rekor_url;
            state.auto_anchor = auto_anchor;
            state.sqlite_paths = sqlite_paths;
            state.webhook = webhook_url.map(|url| WebhookConfig {
                url,
                secret: webhook_secret,
            });

            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let app = router(state);
                let listener = tokio::net::TcpListener::bind(&bind).await?;
                println!("erasure-proof v{} API listening on http://{bind}", env!("CARGO_PKG_VERSION"));
                axum::serve(listener, app).with_graceful_shutdown(stop_requested()).await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
    }

    Ok(())
}

/// Completes on Ctrl-C or SIGTERM. Containers need this: PID 1 ignores SIGTERM by default.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
