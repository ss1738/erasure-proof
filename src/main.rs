use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use erasure_proof::{
    derive_kek, router, AppState, DispositionCertificate, ErasureStore, LawfulBasis,
    ObligationBasis,
};

#[derive(Parser)]
#[command(
    name = "erasure-proof",
    about = "Verifiable global data-erasure & NIST SP 800-88 crypto-shredding ledger"
)]
struct Cli {
    /// Path to persistent state file
    #[arg(long, default_value = "erasure-store.json")]
    state: PathBuf,

    /// Master KEK passphrase (or set ERASURE_KEK env var)
    #[arg(long, env = "ERASURE_KEK")]
    kek: Option<String>,

    #[command(subcommand)]
    command: Commands,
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

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new controller keystore + MMR ledger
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
    },
    /// Withdraw consent & crypto-shred the DEK, issuing a signed NIST 800-88 cert
    Withdraw {
        #[arg(long)]
        id: String,
        /// Caller: "controller" or subject identifier
        #[arg(long, default_value = "controller")]
        by: String,
        #[arg(long)]
        cert_out: Option<PathBuf>,
    },
    /// Sweep expired vaults & lapsed obligations
    CheckDeadlines {
        /// Override current unix epoch seconds (defaults to wall-clock)
        #[arg(long)]
        now: Option<u64>,
    },
    /// Print current MMR root hex
    Root,
    /// Verify a signed DispositionCertificate JSON against an MMR root
    Verify {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        root: String,
    },
    /// Run the HTTP API sidecar
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Bearer API token (required for non-loopback binds unless --allow-unauthenticated)
        #[arg(long, env = "ERASURE_API_TOKEN")]
        api_token: Option<String>,
        /// Explicitly allow unauthenticated HTTP access (for local dev only)
        #[arg(long, default_value_t = false)]
        allow_unauthenticated: bool,
    },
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let kek = require_kek(cli.kek)?;
            let store = ErasureStore::new_with_kek(kek)?;
            store.save(&cli.state)?;
            println!(
                "initialized {} | controller={}",
                cli.state.display(),
                hex::encode(store.controller_id()?)
            );
        }
        Commands::Seal {
            id,
            subject,
            basis,
            obligation,
            ttl,
            data,
            cert_out,
        } => {
            let kek = require_kek(cli.kek)?;
            let mut store = ErasureStore::load(&cli.state, kek)?;
            let now = unix_now();
            let cert = store.seal_record(
                &id,
                subject_hash(&subject),
                basis.into(),
                obligation.into(),
                data.as_bytes(),
                (now, now + ttl),
            )?;
            store.save(&cli.state)?;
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
        Commands::Decrypt { id } => {
            let kek = require_kek(cli.kek)?;
            let store = ErasureStore::load(&cli.state, kek)?;
            let pt = store.decrypt_record(&id)?;
            println!("{}", String::from_utf8_lossy(&pt));
        }
        Commands::Withdraw { id, by, cert_out } => {
            let kek = require_kek(cli.kek)?;
            let mut store = ErasureStore::load(&cli.state, kek)?;
            let caller = if by == "controller" {
                store.controller_id()?
            } else {
                subject_hash(&by)
            };
            let cert = store.withdraw_and_shred(&id, caller, unix_now())?;
            store.save(&cli.state)?;
            let json = serde_json::to_string_pretty(&cert)?;
            if let Some(out) = cert_out {
                fs::write(&out, &json)?;
            } else {
                println!("{json}");
            }
            eprintln!("shredded DEK for vault={} | root={}", id, hex::encode(store.ledger.root()));
        }
        Commands::CheckDeadlines { now } => {
            let kek = require_kek(cli.kek)?;
            let mut store = ErasureStore::load(&cli.state, kek)?;
            let certs = store.check_deadlines(now.unwrap_or_else(unix_now))?;
            store.save(&cli.state)?;
            println!(
                "processed {} deadline events | root={}",
                certs.len(),
                hex::encode(store.ledger.root())
            );
        }
        Commands::Root => {
            let kek = require_kek(cli.kek)?;
            let store = ErasureStore::load(&cli.state, kek)?;
            println!("{}", hex::encode(store.ledger.root()));
        }
        Commands::Verify { cert, root } => {
            let bytes = fs::read(&cert)?;
            let cert: DispositionCertificate = serde_json::from_slice(&bytes)?;
            let root_bytes: [u8; 32] = hex::decode(root.trim())?
                .try_into()
                .map_err(|_| "root must be 32-byte hex")?;
            if cert.verify(&root_bytes) {
                println!(
                    "VALID certificate (leaf={}, mmr_size={})",
                    cert.position.leaf_index, cert.position.mmr_size
                );
            } else {
                eprintln!("INVALID certificate");
                std::process::exit(1);
            }
        }
        Commands::Serve {
            bind,
            api_token,
            allow_unauthenticated,
        } => {
            let is_loopback = bind.starts_with("127.0.0.1:") || bind.starts_with("[::1]:");
            if !is_loopback && api_token.is_none() && !allow_unauthenticated {
                return Err(
                    "refusing to bind non-loopback address without --api-token / ERASURE_API_TOKEN"
                        .into(),
                );
            }
            let kek = require_kek(cli.kek)?;
            let store = if cli.state.exists() {
                ErasureStore::load(&cli.state, kek)?
            } else {
                let s = ErasureStore::new_with_kek(kek)?;
                s.save(&cli.state)?;
                s
            };
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let app = router(AppState::new(store, cli.state, api_token));
                let listener = tokio::net::TcpListener::bind(&bind).await?;
                println!("erasure-proof API listening on http://{bind}");
                axum::serve(listener, app).await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
    }

    Ok(())
}
