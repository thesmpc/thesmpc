//! Signs with the signer nodes directly, without the coordinator service.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use smpc_proto::{
    HexArray, VERSION,
    bundle::Bundle,
    client::Endpoint,
    driver::{Fleet, NodeStatus, SigningKey},
    files::write_file,
    policy::Policy,
    tls::TlsIdentity,
    wire::{EnvelopeWire, KeyRecord},
};
use smpc_tools::{Message, finish, read_json, text};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

#[derive(Parser)]
#[command(name = "smpc-coordinate", version = VERSION, about = "Sign with THESMPC signer nodes directly")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the client certificate that the signer nodes must pin as one of their coordinators
    Setup {
        #[arg(long)]
        name: String,
        /// The new PEM file with the certificate and its private key
        #[arg(long)]
        certificate: PathBuf,
        /// The new bundle file
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Run one signing session and print the verified signature
    Sign {
        #[command(flatten)]
        target: Target,
        /// The key record of the key group. The tool verifies it against the policy
        #[arg(long)]
        record: PathBuf,
        #[command(flatten)]
        message: Message,
        /// A file with one approval token
        #[arg(long, required = true, num_args = 1)]
        token: Vec<PathBuf>,
        /// The name of a signer node that must not take part. Repeat the option for more of them
        #[arg(long)]
        without: Vec<String>,
    },
    /// Print the signed status of every reachable signer node for `smpc-verify status`
    Status {
        #[command(flatten)]
        target: Target,
        /// 32 random bytes as hexadecimal text
        #[arg(long)]
        nonce: HexArray<32>,
    },
}

#[derive(clap::Args)]
struct Target {
    /// The file with the client certificate and the addresses of the signer nodes
    #[arg(long)]
    config: PathBuf,
    /// The policy file of the key group
    #[arg(long)]
    policy: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The PEM file of `setup`. A relative path starts at the directory of this file.
    certificate: PathBuf,
    #[serde(rename = "signer")]
    signers: Vec<SignerAddress>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerAddress {
    name: String,
    address: String,
    fingerprints: Vec<HexArray<64>>,
}

#[derive(Serialize)]
struct StatusResponse {
    signer_status: Vec<EnvelopeWire>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    finish("smpc-coordinate", run(Cli::parse().command).await)
}

fn connect(target: &Target) -> Result<(Policy, Fleet), String> {
    let policy = Policy::load(&target.policy).map_err(text)?;
    let place = |error: &dyn std::fmt::Display| format!("{}: {error}", target.config.display());
    let config = std::fs::read_to_string(&target.config).map_err(|error| place(&error))?;
    let config: Config = toml::from_str(&config).map_err(|error| place(&error.message()))?;
    let path = target.config.parent().unwrap_or_else(|| Path::new("")).join(&config.certificate);
    let pem = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let identity = TlsIdentity::from_pem(&pem, &pem)?;
    let mut endpoints = Vec::new();
    for member in policy.group.members() {
        let signer = config.signers.iter().find(|signer| signer.name == member.name);
        let signer = signer.ok_or_else(|| place(&format!("no address for {}", member.name)))?;
        let pins = signer.fingerprints.iter().map(|pin| pin.0).collect();
        endpoints.push(Endpoint::new(&signer.name, &signer.address, pins, &identity)?);
    }
    let fleet = Fleet::new(Arc::new(policy.group.clone()), endpoints);
    Ok((policy, fleet))
}

fn all(policy: &Policy) -> Vec<u16> {
    (1..=policy.group.n).collect()
}

fn unreachable(policy: &Policy, asked: &[u16], statuses: &[NodeStatus]) {
    for (id, member) in (1..).zip(policy.group.members()) {
        if asked.contains(&id) && !statuses.iter().any(|status| status.id == id) {
            eprintln!("No valid answer from {}.", member.name);
        }
    }
}

async fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Setup { name, certificate, bundle } => {
            let (identity, pem) = TlsIdentity::generate_pem(&name)?;
            write_file(&certificate, pem.as_bytes())?;
            let public = Bundle::Coordinator { name, tls_sha512: HexArray(identity.fingerprint()) };
            write_file(&bundle, public.to_text().as_bytes())?;
            eprintln!("Wrote {} and {}.", certificate.display(), bundle.display());
            eprintln!("Add its fingerprint to a [[coordinator]] entry of each signer node,");
            eprintln!("or to a [[client]] entry of the coordinator.");
            Ok(())
        }
        Command::Status { target, nonce } => {
            let (policy, mut fleet) = connect(&target)?;
            let statuses = fleet.statuses(&nonce.0).await;
            unreachable(&policy, &all(&policy), &statuses);
            let signer_status = statuses.into_iter().map(|status| status.envelope).collect();
            println!("{}", serde_json::to_string(&StatusResponse { signer_status }).map_err(text)?);
            Ok(())
        }
        Command::Sign { target, record, message, token, without } => {
            let (policy, mut fleet) = connect(&target)?;
            // REQ-TOOL-014: a node that is left out cannot delay or disturb this command.
            let members = policy.group.members();
            if let Some(name) = without.iter().find(|name| members.iter().all(|one| one.name != **name)) {
                return Err(format!("the policy has no signer node {name}"));
            }
            let asked = (1..).zip(members).filter(|(_, member)| !without.contains(&member.name));
            let asked: Vec<u16> = asked.map(|(id, _)| id).collect();
            if asked.len() < usize::from(policy.group.t) {
                let (left, needed) = (asked.len(), policy.group.t);
                return Err(format!("--without leaves {left} signer nodes, and a signature needs {needed}"));
            }
            let record: KeyRecord = read_json(&record)?;
            let trusted = policy.group.verify_record(&record).map_err(text)?;
            let digest = message.digest()?;
            let mut tokens = Vec::new();
            for path in &token {
                let token =
                    std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
                tokens.push(token.trim_end().to_owned());
            }
            let nonce = smpc_crypto::random_bytes().map_err(text)?;
            let statuses = fleet.statuses_of(&asked, &nonce).await;
            unreachable(&policy, &asked, &statuses);
            let chosen = fleet
                .select(&statuses, &trusted.group_key())
                .ok_or("too few reachable signer nodes hold a common share generation of this key")?;
            let key =
                SigningKey { public: &chosen.public, generation: chosen.generation, epoch: chosen.epoch };
            let session = smpc_crypto::random_bytes().map_err(text)?;
            let member = |id: u16| policy.group.member(id).map_or("", |member| member.name.as_str());
            let signed = fleet.sign(&session, &key, &digest, &tokens, &chosen.holders, |_| Ok(())).await;
            for name in fleet.failed().iter().map(|id| member(*id)) {
                eprintln!("{name} failed in this session. The option --without {name} leaves it out.");
            }
            let signed = signed.map_err(|error| {
                let used =
                    if error.token_consumed { "Round 2 started, so the tokens count as used." } else { "" };
                format!("{error}. {used}").trim_end().to_owned()
            })?;
            println!("{}", serde_json::to_string(&signed).map_err(text)?);
            Ok(())
        }
    }
}
