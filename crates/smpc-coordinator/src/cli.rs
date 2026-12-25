//! The command line of the coordinator.

use crate::{
    config::Config,
    db::{Db, KeyRow},
    service::{self, Service},
};
use clap::{Parser, Subcommand};
use nix::sys::resource::{Resource, setrlimit};
use smpc_crypto::encoding::to_hex;
use smpc_proto::{
    HexArray, MAX_PUBLIC_BODY, VERSION, bundle::Bundle, files::write_file, log, policy::Policy,
    server::Server, tls::TlsIdentity, wire,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

const TLS_FILE: &str = "tls.pem";
const NEXT_TLS_FILE: &str = "tls-next.pem";

#[derive(Parser)]
#[command(name = "smpc-coordinator", version = VERSION, about = "The coordinator service of THESMPC")]
struct Cli {
    /// The configuration file
    #[arg(long, default_value = "/etc/thesmpc/coordinator.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the database and the TLS key, and write the public bundle
    Setup {
        /// The new bundle file
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Serve requests until SIGTERM
    Run,
    /// Rebuild the record of a key group from its signer nodes. All of them must be reachable
    ImportKey {
        /// The policy file of the key group
        #[arg(long)]
        policy: PathBuf,
    },
    /// Create a second TLS certificate, or make it the active one
    RotateCert {
        /// The new bundle file with the fingerprint of the second certificate
        #[arg(long, required_unless_present = "activate")]
        bundle: Option<PathBuf>,
        /// Replace the first certificate. Restart the coordinator afterwards
        #[arg(long, conflicts_with = "bundle")]
        activate: bool,
    },
    /// Read the audit records
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Write every audit record as one JSON line to standard output
    Export,
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match Config::load(&cli.config).and_then(|config| run(&config, &cli.command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("smpc-coordinator: {error}");
            ExitCode::FAILURE
        }
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn run(config: &Config, command: &Command) -> Result<(), String> {
    // A core file would contain the private key of the certificate. REQ-SEC-036
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(text)?;
    match command {
        Command::Setup { bundle } => {
            let identity = new_certificate(config, TLS_FILE)?;
            Db::create(&config.data_dir)?;
            write_bundle(config, &identity, bundle)
        }
        Command::Run => {
            let lock = std::fs::File::create(config.data_dir.join("lock")).map_err(text)?;
            lock.try_lock().map_err(|_| "another coordinator process uses this database".to_owned())?;
            let runtime = runtime()?;
            let result = runtime.block_on(serve(config));
            // A check of the audit chain whose client left can still run. It only reads.
            runtime.shutdown_background();
            result
        }
        Command::ImportKey { policy } => runtime()?.block_on(import(config, policy)),
        Command::RotateCert { bundle: Some(bundle), .. } => {
            let identity = new_certificate(config, NEXT_TLS_FILE)?;
            write_bundle(config, &identity, bundle)?;
            println!("Add the new fingerprint beside the old one at every signer node and client.");
            println!("Then run this command with --activate.");
            Ok(())
        }
        Command::RotateCert { .. } => {
            let (next, current) = (config.data_dir.join(NEXT_TLS_FILE), config.data_dir.join(TLS_FILE));
            std::fs::rename(&next, &current).map_err(|error| format!("{}: {error}", next.display()))?;
            println!(
                "The second certificate is active. Restart the coordinator and remove the old fingerprint."
            );
            Ok(())
        }
        Command::Audit { command: AuditCommand::Export } => {
            let mut out = std::io::stdout().lock();
            let mut written = Ok(());
            Db::open(&config.data_dir)?.each_audit_record(|record, _| {
                written = writeln!(out, "{record}");
                written.is_ok()
            })?;
            written.map_err(text)
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(text)
}

fn new_certificate(config: &Config, file: &str) -> Result<TlsIdentity, String> {
    let (identity, pem) = TlsIdentity::generate_pem(&config.name)?;
    write_file(&config.data_dir.join(file), pem.as_bytes())?;
    Ok(identity)
}

fn write_bundle(config: &Config, identity: &TlsIdentity, path: &Path) -> Result<(), String> {
    let bundle =
        Bundle::Coordinator { name: config.name.clone(), tls_sha512: HexArray(identity.fingerprint()) };
    write_file(path, bundle.to_text().as_bytes())?;
    println!(
        "Wrote {}. Send this file to the operators of the signer nodes and of the clients.",
        path.display()
    );
    Ok(())
}

fn tls_identity(config: &Config) -> Result<TlsIdentity, String> {
    let path = config.data_dir.join(TLS_FILE);
    let pem = Zeroizing::new(std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?);
    TlsIdentity::from_pem(&pem, &pem)
}

async fn serve(config: &Config) -> Result<(), String> {
    let tls = tls_identity(config)?;
    let (clients, pins) = config.clients()?;
    let service = Service::new(Db::open(&config.data_dir)?, config.signers(&tls)?, clients, config)?;
    let server = Server::bind(&config.listen, &tls, pins, MAX_PUBLIC_BODY).await.map_err(text)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(text)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(text)?;
    let address = server.address().map_err(text)?;
    tokio::spawn(Arc::clone(&service).maintain());
    tokio::spawn(Arc::clone(&service).watch_storage());
    log::message("started", &format!("{} serves {address}, version {VERSION}", config.name));
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    let handler = Arc::clone(&service);
    server.run(move |request| Arc::clone(&handler).route(request), stop, service::STOP_LIMIT).await;
    service.drain().await;
    log::message("stopped", &config.name);
    Ok(())
}

/// REQ-ARCH-031
async fn import(config: &Config, policy: &Path) -> Result<(), String> {
    let policy = Policy::load(policy).map_err(text)?;
    let signers = config.signers(&tls_identity(config)?)?;
    let names: Vec<_> = policy.group.members().iter().map(|member| member.name.clone()).collect();
    let group = service::group(&signers, &policy.group.key_id, policy.group.suite, policy.group.t, &names)?;
    if group.policy_hash() != policy.group.policy_hash() {
        return Err("a signer bundle of the configuration differs from the policy".into());
    }
    let db = Db::open(&config.data_dir)?;
    let row = KeyRow {
        key_id: group.key_id.clone(),
        suite_id: group.suite.id().to_owned(),
        t: group.t,
        signers: names,
        policy_hash: *group.policy_hash(),
        record: None,
        pending: false,
    };
    let known = db.key(&row.key_id).map_err(text)?;
    if known.as_ref().is_some_and(|known| known.policy_hash != row.policy_hash) {
        return Err(format!("{}: the database has another key group with this name", row.key_id));
    }
    if known.is_none() {
        db.insert_key(&row).map_err(text)?;
    }
    let result = service::fleet(&signers, Arc::new(group)).import(&db).await;
    let record = match result {
        Ok(record) => record,
        Err(error) => {
            db.remove_unused_key(&row.key_id).map_err(text)?;
            return Err(format!(
                "{error}. All {} signer nodes must answer and hold a common generation",
                row.signers.len()
            ));
        }
    };
    if known.and_then(|known| known.record).is_some_and(|known| known.group_key != record.group_key) {
        return Err(format!("{}: the signer nodes hold another group key than the database", row.key_id));
    }
    db.set_record(&record).map_err(text)?;
    println!(
        "Imported {} at epoch {}, generation {}",
        row.key_id,
        record.key_epoch,
        wire::short(&record.generation.0)
    );
    println!("Group key SHA-512: {}", to_hex(&smpc_crypto::sha512(&record.group_key.0)));
    Ok(())
}
