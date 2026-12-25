use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use erasure_proof::{
    router, AppState, DispositionCertificate, ErasureStore, LawfulBasis, ObligationBasis,
};

#[derive(Parser)]
#[command(
    name = "erasure-proof",
    about = "Verifiable GDPR Art. 17 / NIST SP 800-88 crypto-shredding & disposition ledger"
)]
struct Cli {
    /// Path to persistent state file
    #[arg(long, default_value = "erasure-store.json")]
    state: PathBuf,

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
    },
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn subject_hash(subject: &str) -> [u8; 32] {
    *blake3::hash(subject.as_bytes()).as_bytes()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let store = ErasureStore::new_random();
            store.save(&cli.state)?;
            println!(
                "initialized {} | controller={}",
                cli.state.display(),
                hex::encode(store.controller_id())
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
            let mut store = ErasureStore::load(&cli.state)?;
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
            let store = ErasureStore::load(&cli.state)?;
            let pt = store.decrypt_record(&id)?;
            println!("{}", String::from_utf8_lossy(&pt));
        }
        Commands::Withdraw { id, by, cert_out } => {
            let mut store = ErasureStore::load(&cli.state)?;
            let caller = if by == "controller" {
                store.controller_id()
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
            let mut store = ErasureStore::load(&cli.state)?;
            let certs = store.check_deadlines(now.unwrap_or_else(unix_now));
            store.save(&cli.state)?;
            println!(
                "processed {} deadline events | root={}",
                certs.len(),
                hex::encode(store.ledger.root())
            );
        }
        Commands::Root => {
            let store = ErasureStore::load(&cli.state)?;
            println!("{}", hex::encode(store.ledger.root()));
        }
        Commands::Verify { cert, root } => {
            let bytes = fs::read(&cert)?;
            let cert: DispositionCertificate = serde_json::from_slice(&bytes)?;
            let root_bytes: [u8; 32] = hex::decode(root.trim())?
                .try_into()
                .map_err(|_| "root must be 32-byte hex")?;
            if cert.verify(&root_bytes) {
                println!("VALID certificate (leaf={}, mmr_size={})", cert.position.leaf_index, cert.position.mmr_size);
            } else {
                eprintln!("INVALID certificate");
                std::process::exit(1);
            }
        }
        Commands::Serve { bind } => {
            let store = if cli.state.exists() {
                ErasureStore::load(&cli.state)?
            } else {
                let s = ErasureStore::new_random();
                s.save(&cli.state)?;
                s
            };
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let app = router(AppState::new(store, cli.state));
                let listener = tokio::net::TcpListener::bind(&bind).await?;
                println!("erasure-proof API listening on http://{bind}");
                axum::serve(listener, app).await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
    }

    Ok(())
}
