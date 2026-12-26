//! The commands of `smpc-signer`. The binary and the test build share this code.

use crate::{
    Hook,
    api::Handle,
    backup,
    config::{Config, MasterKey},
    credential, harden,
    node::Node,
    store::{self, SCHEMA_VERSION, Store, put_secret, secret, set_meta},
};
use clap::{Parser, Subcommand};
use secrecy::ExposeSecret;
use smpc_crypto::{
    encoding::to_hex, identity::IdentityKey, kdf::SALT_LEN, random_bytes, secret_from, token::MAX_CLOCK_SKEW,
};
use smpc_proto::{
    HexArray, MAX_INTERNAL_BODY, VERSION,
    bundle::Bundle,
    files::{read_secret, write_file},
    generation::State,
    log,
    policy::Policy,
    server::Server,
    tls::TlsIdentity,
    wire,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

/// The time for open requests to get their answers during a stop. A request takes much less.
const STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Parser)]
#[command(
    name = "smpc-signer",
    version = VERSION,
    about = "A signer node of THESMPC",
    after_help = "If the configuration has `master_key = { passphrase = true }`, each command that opens the storage asks \
                  for the passphrase on the terminal. If standard input is not a terminal, it reads one line from there."
)]
struct Cli {
    /// The configuration file
    #[arg(long, default_value = "/etc/smpc-signer/signer.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the keys and the storage of a new signer node, and write its public bundle
    Setup {
        /// The new bundle file
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Serve requests until SIGTERM. SIGHUP loads the policy files again
    Run,
    /// Print each key group with its share generations and their backup state
    Status,
    /// Check the policy files and compare them with the stored key groups
    CheckPolicy,
    /// Write one encrypted backup file and show its key once
    ///
    /// The key goes to standard output, on the line that starts with `Backup key: `. Do not let a log keep it.
    Backup {
        /// The new backup file
        #[arg(long)]
        output: PathBuf,
    },
    /// Create the storage from a backup file
    ///
    /// It asks for the backup key on the terminal. If standard input is not a terminal, it reads the key as one line from
    /// there.
    Restore {
        /// The backup file
        #[arg(long)]
        input: PathBuf,
    },
    /// Create a second TLS certificate, or make it the active one
    RotateCert {
        /// The new bundle file with the fingerprint of the second certificate
        #[arg(long, required_unless_present = "activate")]
        bundle: Option<PathBuf>,
        /// Replace the first certificate. Restart the node afterwards
        #[arg(long, conflicts_with = "bundle")]
        activate: bool,
    },
    /// Read the local audit records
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

/// Runs one command. `hook` can stop a test build at a crash point.
pub fn main<H: Hook>(hook: H) -> ExitCode {
    let cli = Cli::parse();
    match run(&cli, hook) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("smpc-signer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run<H: Hook>(cli: &Cli, hook: H) -> Result<(), String> {
    let config = Config::load(&cli.config)?;
    match &cli.command {
        Command::Status => return status(&config),
        Command::Audit { command: AuditCommand::Export } => return audit_export(&config),
        Command::CheckPolicy => return check_policy(&config),
        _ => {}
    }
    // Every other command loads a secret.
    harden::apply()?;
    match &cli.command {
        Command::Setup { bundle } => setup(&config, bundle),
        Command::Run => serve(&config, hook),
        Command::Backup { output } => make_backup(&config, output),
        Command::Restore { input } => restore(&config, input),
        Command::RotateCert { bundle: Some(bundle), .. } => new_certificate(&config, bundle),
        Command::RotateCert { .. } => activate_certificate(&config),
        Command::Status | Command::Audit { .. } | Command::CheckPolicy => Ok(()),
    }
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn new_salt(config: &Config) -> Result<Option<[u8; SALT_LEN]>, String> {
    match config.master_key {
        MasterKey::File(_) => Ok(None),
        MasterKey::Passphrase(_) => random_bytes().map(Some).map_err(text),
    }
}

fn open(config: &Config) -> Result<Store, String> {
    let salt = store::read_salt(&config.data_dir)?;
    Store::open(&config.data_dir, credential::master_key(config, salt.as_ref(), false)?)
}

fn write_bundle(
    path: &Path,
    config: &Config,
    identity: &IdentityKey,
    tls: &TlsIdentity,
) -> Result<(), String> {
    let bundle = Bundle::Signer {
        name: config.name.clone(),
        ed25519: HexArray(identity.public().ed25519),
        ml_dsa_65: smpc_proto::Hex(identity.public().ml_dsa_65.clone()),
        tls_sha512: HexArray(tls.fingerprint()),
    };
    write_file(path, bundle.to_text().as_bytes())?;
    println!(
        "Wrote {}. Send this file to the operators of the coordinator and of the other nodes.",
        path.display()
    );
    Ok(())
}

fn setup(config: &Config, bundle: &Path) -> Result<(), String> {
    if config.data_dir.join(store::FILE_NAME).exists() {
        return Err(format!("{}: the storage already exists", config.data_dir.display()));
    }
    let salt = new_salt(config)?;
    let master = credential::master_key(config, salt.as_ref(), true)?;
    let (identity, tls) = backup::setup(&config.data_dir, &config.name, master, salt.as_ref())?;
    write_bundle(bundle, config, &identity, &tls)
}

fn load_policies(config: &Config) -> Result<crate::node::Policies, String> {
    Policy::load_dir(&config.policy_dir).map_err(text)
}

fn serve<H: Hook>(config: &Config, hook: H) -> Result<(), String> {
    let lock = std::fs::File::create(config.data_dir.join("lock")).map_err(text)?;
    lock.try_lock().map_err(|_| "another signer process uses this storage".to_owned())?;
    let policies = load_policies(config)?;
    let pins = config.pins()?;
    let store = open(config)?;
    let tls = backup::tls_identity(&store)?;
    let node = Node::start(store, &config.name, policies, hook)?;
    let (handle, thread) = Handle::spawn(node).map_err(text)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .map_err(text)?;
    runtime.block_on(async {
        let server = Server::bind(&config.listen, &tls, pins, MAX_INTERNAL_BODY).await.map_err(text)?;
        drop(tls);
        let mut terminate = signal(SignalKind::terminate()).map_err(text)?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(text)?;
        let mut reload = signal(SignalKind::hangup()).map_err(text)?;
        tokio::spawn(handle.clone().tick());
        let address = server.address().map_err(text)?;
        log::message("started", &format!("{} serves {address}, version {VERSION}", config.name));
        let stop = async {
            loop {
                tokio::select! {
                    _ = terminate.recv() => return,
                    _ = interrupt.recv() => return,
                    _ = reload.recv() => match load_policies(config) {
                        Ok(policies) => {
                            let count = policies.len();
                            drop(handle.run(move |node| node.set_policies(policies)).await);
                            log::message("policies_loaded", &format!("{count} policies"));
                        }
                        Err(error) => log::message("policies_kept", &format!("the new policies are invalid: {error}")),
                    }
                }
            }
        };
        let requests = handle.clone();
        server.run(move |request| requests.clone().route(request), stop, STOP_LIMIT).await;
        Ok::<_, String>(())
    })?;
    // The node thread ends after its last handle. Its memory is overwritten before this process exits.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    drop(handle);
    thread.join().map_err(|_| "the node thread failed".to_owned())?;
    log::message("stopped", "all secrets are overwritten");
    Ok(())
}

fn status(config: &Config) -> Result<(), String> {
    let db = store::peek(&config.data_dir)?;
    println!("{}, storage format {SCHEMA_VERSION}", config.name);
    let mut query = db
        .prepare(
            "SELECT g.key_id, k.suite_id, k.t, k.n, k.participant, g.id, g.epoch, g.state, g.backed_up
             FROM generations g JOIN key_groups k USING (key_id) ORDER BY g.key_id, g.epoch, g.id",
        )
        .map_err(text)?;
    let mut rows = query.query([]).map_err(text)?;
    let mut last = String::new();
    while let Some(row) = rows.next().map_err(text)? {
        let key_id: String = row.get(0).map_err(text)?;
        if key_id != last {
            let suite: String = row.get(1).map_err(text)?;
            let (t, n, me): (u16, u16, u16) =
                (row.get(2).map_err(text)?, row.get(3).map_err(text)?, row.get(4).map_err(text)?);
            println!("{key_id}: {suite}, {t} of {n}, participant {me}");
            last = key_id;
        }
        let (id, epoch, state, backed_up): ([u8; 64], u64, u8, bool) = (
            row.get(5).map_err(text)?,
            row.get(6).map_err(text)?,
            row.get(7).map_err(text)?,
            row.get(8).map_err(text)?,
        );
        let state = State::from_number(state).ok_or("unknown state")?;
        let backup = match (state, backed_up) {
            (State::Pending, _) => "not in backups until it is active",
            (_, true) => "in the newest backup",
            (_, false) => "BACKUP REQUIRED",
        };
        println!("  epoch {epoch}  {}  {}  {backup}", state.name(), wire::short(&id));
    }
    if last.is_empty() {
        println!("no key groups");
    }
    Ok(())
}

fn check_policy(config: &Config) -> Result<(), String> {
    let policies = load_policies(config)?;
    let mut wrong = 0;
    let stored = if config.data_dir.join(store::FILE_NAME).exists() {
        let db = store::peek(&config.data_dir)?;
        let mut query = db.prepare("SELECT key_id, policy_hash FROM key_groups").map_err(text)?;
        let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, [u8; 64]>(1)?)));
        rows.map_err(text)?.collect::<Result<std::collections::BTreeMap<_, _>, _>>().map_err(text)?
    } else {
        std::collections::BTreeMap::new()
    };
    for (key_id, policy) in &policies {
        let state = match stored.get(key_id) {
            None => "no key group yet",
            Some(hash) if hash == policy.group.policy_hash() => "matches the stored key group",
            Some(_) => {
                wrong += 1;
                "DOES NOT MATCH the stored key group"
            }
        };
        println!("{key_id}: valid, {state}, policy hash {}", to_hex(policy.group.policy_hash()));
    }
    for key_id in stored.keys().filter(|key_id| !policies.contains_key(*key_id)) {
        wrong += 1;
        println!("{key_id}: NO POLICY for this stored key group");
    }
    if wrong == 0 { Ok(()) } else { Err(format!("{wrong} key groups cannot be used")) }
}

fn make_backup(config: &Config, output: &Path) -> Result<(), String> {
    let mut store = open(config)?;
    let summary = backup::create(&mut store, output)?;
    println!("Wrote {}", output.display());
    let mut former = false;
    for (key_id, epochs) in &summary.groups {
        let text: Vec<_> = epochs.iter().map(u64::to_string).collect();
        println!("  {key_id}: epoch {}", text.join(" and the former epoch "));
        former |= epochs.len() > 1;
    }
    println!("Backup key: {}", summary.key.as_str());
    println!("This key is shown only once. Store it apart from the file.");
    println!("Now destroy the earlier backup files of this node and their keys.");
    if former {
        // REQ-BKP-013
        println!("This file also contains former key shares, because they stay usable until the purge.");
        println!("After the purge, make a new backup and destroy this file too.");
    }
    std::io::stdout().flush().map_err(text)
}

fn restore(config: &Config, input: &Path) -> Result<(), String> {
    if config.data_dir.join(store::FILE_NAME).exists() {
        return Err(format!("{}: the storage already exists", config.data_dir.display()));
    }
    let key = read_secret("Backup key: ", false)?;
    let key = smpc_crypto::encoding::from_hex(&key).map(Zeroizing::new).and_then(|key| secret_from(&key));
    let key = key.map_err(|_| "a backup key has 64 hexadecimal characters".to_owned())?;
    let salt = new_salt(config)?;
    let master = credential::master_key(config, salt.as_ref(), true)?;
    let groups = backup::restore(&config.data_dir, input, &key, master, salt.as_ref())?;
    println!("Restored {} key groups: {}", groups.len(), groups.join(", "));
    println!(
        "The node rejects every approval that was created before now or in the next {MAX_CLOCK_SKEW} seconds."
    );
    println!("Install the current policy files before you start it. The backup contains none.");
    Ok(())
}

/// Prepares the second certificate. The storage changes only if the bundle file exists too. REQ-SEC-034
fn new_certificate(config: &Config, bundle: &Path) -> Result<(), String> {
    let mut store = open(config)?;
    let identity = backup::identity(&store)?;
    let tls = TlsIdentity::generate(&config.name)?;
    let tx = store.begin().map_err(text)?;
    put_secret(tx.db(), tx.vault, secret::NEXT_TLS_KEY, tls.key.secret_der())?;
    set_meta(tx.db(), "next-tls-certificate", &tls.certificate).map_err(text)?;
    // An existing file is an error here, so a repeated command cannot replace a certificate that others know.
    write_bundle(bundle, config, &identity, &tls)?;
    if let Err(error) = tx.commit() {
        // This bundle names a certificate that the node does not have.
        std::fs::remove_file(bundle).map_err(|_| format!("{error}. Delete {}.", bundle.display()))?;
        return Err(text(error));
    }
    println!(
        "Add the new fingerprint beside the old one at every coordinator. Then run this command with --activate."
    );
    Ok(())
}

fn activate_certificate(config: &Config) -> Result<(), String> {
    let mut store = open(config)?;
    let certificate = store.meta("next-tls-certificate")?.ok_or("there is no second certificate")?;
    let key = store.secret(secret::NEXT_TLS_KEY)?;
    let tls = TlsIdentity::from_der(&certificate, key.expose_secret())?;
    let tx = store.begin().map_err(text)?;
    put_secret(tx.db(), tx.vault, secret::TLS_KEY, tls.key.secret_der())?;
    set_meta(tx.db(), "tls-certificate", &tls.certificate).map_err(text)?;
    for name in ["next-tls-certificate", secret::NEXT_TLS_KEY] {
        tx.db().execute("DELETE FROM meta WHERE name = ?1", [name]).map_err(text)?;
    }
    tx.commit().map_err(text)?;
    println!(
        "The second certificate is active. Restart the node, make a backup, and remove the old fingerprint."
    );
    Ok(())
}

fn audit_export(config: &Config) -> Result<(), String> {
    let db = store::peek(&config.data_dir)?;
    let mut query = db.prepare("SELECT record FROM audit ORDER BY record_index").map_err(text)?;
    let mut rows = query.query([]).map_err(text)?;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    while let Some(row) = rows.next().map_err(text)? {
        writeln!(out, "{}", row.get::<_, String>(0).map_err(text)?).map_err(text)?;
    }
    out.flush().map_err(text)
}
