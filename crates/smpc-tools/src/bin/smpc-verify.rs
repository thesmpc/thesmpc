//! Checks signatures, key records, and signer statuses without a network connection, and writes policy files.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde::Deserialize;
use smpc_crypto::{encoding::to_hex, group::verify_signature};
use smpc_proto::{
    HexArray, VERSION,
    bundle::Bundle,
    driver::check_status,
    files::write_file,
    policy::{ApproverFile, Policy, PolicyFile, RateLimitFile, SignerFile},
    wire::{self, EnvelopeWire, KeyRecord},
};
use smpc_tools::{Message, finish, read_json, suite_names, text};
use std::{io::Read, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "smpc-verify", version = VERSION, about = "Check signatures and keys of THESMPC offline")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify a signature. The exit status is 0 only for a valid one
    Signature {
        #[command(flatten)]
        key: Key,
        #[command(flatten)]
        message: Message,
        /// The `signature_payload` as hexadecimal text, or `-` to read it from standard input
        #[arg(long)]
        signature: String,
    },
    /// Verify that all signer nodes of a policy file agreed on a key record, and print its group key
    GroupKey {
        #[command(flatten)]
        proof: Proof,
    },
    /// Verify the signed status of every signer node, and that all of them use the approval policy of the file
    Status {
        /// The policy file of the key group
        #[arg(long)]
        policy: PathBuf,
        /// The nonce that the status request contained
        #[arg(long)]
        nonce: HexArray<32>,
        /// The response to that request
        #[arg(long)]
        response: PathBuf,
    },
    /// Write the policy file of a new key group from the bundle files of its signer nodes and approvers
    Policy {
        /// Your name for the new key group. It can never change
        #[arg(long)]
        key_id: String,
        /// The signature algorithm of the key group. It can never change
        #[arg(long, value_parser = suite_names())]
        suite: String,
        /// The number of signer nodes that sign together. It can never change
        #[arg(long)]
        t: u16,
        /// The name that every approval token must contain as `aud`
        #[arg(long)]
        service_name: String,
        /// A signer bundle. The order of these options gives the participant IDs
        #[arg(long, required = true, num_args = 1)]
        signer: Vec<PathBuf>,
        /// An approver bundle
        #[arg(long, required = true, num_args = 1)]
        approver: Vec<PathBuf>,
        /// The number of approvers that must approve each signature
        #[arg(long, default_value_t = 1)]
        required_approvals: u16,
        /// The longest time in seconds for which an approval token can be valid
        #[arg(long, default_value_t = 86400)]
        max_token_lifetime_seconds: u64,
        /// The largest number of signatures in one window
        #[arg(long, requires = "rate_window_seconds")]
        rate_count: Option<u32>,
        /// The length of this window in seconds
        #[arg(long, requires = "rate_count")]
        rate_window_seconds: Option<u32>,
        /// The new policy file
        #[arg(long)]
        output: PathBuf,
    },
}

/// The trusted group key: from a proved record, or given by the caller.
#[derive(clap::Args)]
#[group(skip)]
struct Key {
    /// The policy file of the key group. Use it together with --record
    #[arg(long, requires = "record", conflicts_with_all = ["group_key", "suite", "key_id"])]
    policy: Option<PathBuf>,
    /// The key record of the key group
    #[arg(long, requires = "policy")]
    record: Option<PathBuf>,
    /// A group key that you already verified, as hexadecimal text
    #[arg(long, requires_all = ["suite", "key_id"], required_unless_present = "policy")]
    group_key: Option<String>,
    /// The suite of this group key
    #[arg(long, value_parser = suite_names())]
    suite: Option<String>,
    /// The name of its key group
    #[arg(long)]
    key_id: Option<String>,
}

#[derive(clap::Args)]
struct Proof {
    /// The policy file of the key group. The tool trusts only this file
    #[arg(long)]
    policy: PathBuf,
    /// The key record from the coordinator
    #[arg(long)]
    record: PathBuf,
}

/// The part of a key response that carries the signed statuses.
#[derive(Deserialize)]
struct StatusResponse {
    signer_status: Vec<EnvelopeWire>,
}

fn main() -> ExitCode {
    finish("smpc-verify", run(Cli::parse().command))
}

fn prove(proof: &Proof) -> Result<(Policy, Vec<u8>), String> {
    let policy = Policy::load(&proof.policy).map_err(text)?;
    let record: KeyRecord = read_json(&proof.record)?;
    let public = policy.group.verify_record(&record).map_err(text)?;
    Ok((policy, public.group_key()))
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Signature { key, message, signature } => {
            let (suite, key_id, group_key) = match key {
                Key { policy: Some(policy), record: Some(record), .. } => {
                    let (policy, group_key) = prove(&Proof { policy, record })?;
                    (policy.group.suite, policy.group.key_id, group_key)
                }
                Key { group_key: Some(group_key), suite: Some(suite), key_id: Some(key_id), .. } => {
                    let group_key = smpc_crypto::encoding::from_hex(&group_key).map_err(text)?;
                    (wire::suite(&suite).map_err(text)?, key_id, group_key)
                }
                Key { .. } => return Err("give a policy and a record, or a group key".into()),
            };
            let mut signature = signature;
            if signature == "-" {
                signature.clear();
                std::io::stdin().read_to_string(&mut signature).map_err(text)?;
            }
            let signature = smpc_crypto::encoding::from_hex(signature.trim_end()).map_err(text)?;
            let signers = verify_signature(suite, &group_key, &key_id, &message.digest()?, &signature)
                .map_err(|_| "the signature is NOT valid")?;
            println!("The signature is valid.");
            if !signers.is_empty() {
                println!(
                    "Participants: {}",
                    signers.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                );
            }
            Ok(())
        }
        Command::GroupKey { proof } => {
            println!("{}", to_hex(&prove(&proof)?.1));
            Ok(())
        }
        Command::Status { policy, nonce, response } => status(&policy, &nonce, &response),
        Command::Policy {
            key_id,
            suite,
            t,
            service_name,
            signer,
            approver,
            required_approvals,
            max_token_lifetime_seconds,
            rate_count,
            rate_window_seconds,
            output,
        } => {
            let mut signers = Vec::new();
            for path in &signer {
                let Bundle::Signer { name, ed25519, ml_dsa_65, .. } = Bundle::load(path)? else {
                    return Err(format!("{}: this is not the bundle of a signer node", path.display()));
                };
                signers.push(SignerFile { name, ed25519, ml_dsa_65 });
            }
            let mut approvers = Vec::new();
            for path in &approver {
                let Bundle::Approver { iss, alg, public_key } = Bundle::load(path)? else {
                    return Err(format!("{}: this is not the bundle of an approver", path.display()));
                };
                approvers.push(ApproverFile { iss, alg, public_key });
            }
            let rate_limit = rate_count
                .zip(rate_window_seconds)
                .map(|(count, window_seconds)| RateLimitFile { count, window_seconds });
            let file = PolicyFile {
                key_id,
                suite_id: suite,
                t,
                service_name,
                required_approvals,
                max_token_lifetime_seconds,
                rate_limit,
                signers,
                approvers,
            };
            let policy = Policy::from_file(&file).map_err(text)?;
            write_file(&output, toml::to_string(&file).map_err(text)?.as_bytes())?;
            println!("Wrote {}", output.display());
            println!("Policy hash: {}", to_hex(policy.group.policy_hash()));
            println!("Copy this file to every signer node, and compare the hash there with `check-policy`.");
            Ok(())
        }
    }
}

/// REQ-TOOL-009: a signer node with another approver list or another limit must not stay hidden.
fn status(policy: &std::path::Path, nonce: &HexArray<32>, response: &std::path::Path) -> Result<(), String> {
    let policy = Policy::load(policy).map_err(text)?;
    let response: StatusResponse = read_json(response)?;
    let expected = policy.approvals.hash();
    let mut wrong = 0;
    for (id, member) in (1..).zip(policy.group.members()) {
        let found = response
            .signer_status
            .iter()
            .find_map(|wire| check_status(&policy.group, id, &nonce.0, wire).ok());
        let line = match found {
            None => "NO VALID STATUS".to_owned(),
            Some(status) if status.approvals != expected => {
                format!("ANOTHER APPROVAL POLICY, hash {}", to_hex(&status.approvals))
            }
            Some(status) => {
                let list = status.held.iter().map(|held| {
                    let state =
                        smpc_proto::generation::State::from_number(held.state).map_or("?", |s| s.name());
                    let backup = if held.backed_up { "backed up" } else { "no backup" };
                    format!("epoch {} {state} ({backup})", held.epoch)
                });
                println!("{}: {}", member.name, list.collect::<Vec<_>>().join(", "));
                continue;
            }
        };
        wrong += 1;
        println!("{}: {line}", member.name);
    }
    if wrong == 0 {
        println!("All signer nodes use the approval policy of the file.");
        Ok(())
    } else {
        Err(format!("{wrong} of {} signer nodes failed the check", policy.group.n))
    }
}
