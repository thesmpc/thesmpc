//! Runs the shared session drivers as an honest coordinator. It is a test program.
//!
//! Usage: `smpc-drive FLEET.json POLICY.toml create|create-again|refresh|settle|purge|import|verify|sign`
//! `create-again` expects that the first creation fails, and repeats it with the same connections.
//! `SMPC_TEST_STOP=save` ends the program after the confirmations are stored and before any commit.
//! `SMPC_TEST_KEY_LIMIT` and `SMPC_TEST_SIGN_LIMIT` replace the session limits of the coordinator, in seconds.
#![forbid(unsafe_code)]

use serde::Deserialize;
use smpc_proto::{
    ApiError, ErrorCode, Hex, HexArray,
    client::Endpoint,
    driver::{Fleet, SigningKey, Store},
    policy::Policy,
    tls::TlsIdentity,
    wire::EnvelopeWire,
};
use std::{path::PathBuf, sync::Arc, time::Duration};

#[derive(Deserialize)]
struct FleetFile {
    certificate: PathBuf,
    store: PathBuf,
    nodes: Vec<NodeFile>,
}

#[derive(Deserialize)]
struct NodeFile {
    name: String,
    address: String,
    fingerprint: HexArray<64>,
}

#[derive(Deserialize)]
struct SignFile {
    digest: Hex,
    tokens: Vec<String>,
    candidates: Vec<u16>,
}

struct FileStore(PathBuf);

impl Store for FileStore {
    fn save(&self, key_id: &str, confirmations: &[EnvelopeWire]) -> Result<(), ApiError> {
        let write = || {
            let file = std::fs::File::create(self.0.join(format!("{key_id}.json")))?;
            serde_json::to_writer(&file, confirmations)?;
            file.sync_all()
        };
        write().map_err(|_| ApiError::new(ErrorCode::StorageSync))?;
        if std::env::var("SMPC_TEST_STOP").is_ok_and(|stop| stop == "save") {
            std::process::exit(3);
        }
        Ok(())
    }
}

fn seconds(name: &str) -> Option<Duration> {
    std::env::var(name).ok()?.parse().ok().map(Duration::from_secs)
}

async fn run() -> Result<String, String> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let [fleet, policy, command] = arguments.as_slice() else { return Err("wrong arguments".into()) };
    let text = std::fs::read(fleet).map_err(|error| error.to_string())?;
    let file: FleetFile = serde_json::from_slice(&text).map_err(|error| error.to_string())?;
    let pem = std::fs::read(&file.certificate).map_err(|error| error.to_string())?;
    let identity = TlsIdentity::from_pem(&pem, &pem)?;
    let policy = Policy::load(policy.as_ref()).map_err(|error| error.to_string())?;
    if command == "verify" {
        let record = serde_json::from_reader(std::io::stdin()).map_err(|error| error.to_string())?;
        return policy.group.verify_record(&record).map(|_| "true".into()).map_err(|error| error.to_string());
    }
    let policy_group = Arc::new(policy.group);
    let endpoints = file
        .nodes
        .iter()
        .map(|node| Endpoint::new(&node.name, &node.address, vec![node.fingerprint.0], &identity));
    let mut fleet = Fleet::new(Arc::clone(&policy_group), endpoints.collect::<Result<Vec<_>, _>>()?);
    if let Some(limit) = seconds("SMPC_TEST_KEY_LIMIT") {
        fleet = fleet.key_limit(limit);
    }
    if let Some(limit) = seconds("SMPC_TEST_SIGN_LIMIT") {
        fleet = fleet.sign_limit(limit);
    }
    let store = FileStore(file.store);
    let session = smpc_crypto::random_bytes().map_err(|error| error.to_string())?;
    let api = |error: ApiError| serde_json::to_string(&error).unwrap_or_default();
    let json =
        |value: &smpc_proto::wire::KeyRecord| serde_json::to_string(value).map_err(|error| error.to_string());
    match command.as_str() {
        "create" => json(&fleet.create(&session, &store).await.map_err(api)?),
        "create-again" => {
            if fleet.create(&session, &store).await.is_ok() {
                return Err("the first creation did not fail".into());
            }
            let session = smpc_crypto::random_bytes().map_err(|error| error.to_string())?;
            json(&fleet.create(&session, &store).await.map_err(api)?)
        }
        "refresh" => json(&fleet.refresh(&session, &store).await.map_err(api)?),
        "import" => json(&fleet.import(&store).await.map_err(api)?),
        "settle" => fleet.settle(&store).await.map_err(api).map(|statuses| statuses.len().to_string()),
        "sign" => {
            let request: SignFile =
                serde_json::from_reader(std::io::stdin()).map_err(|error| error.to_string())?;
            let record = fleet.import(&store).await.map_err(api)?;
            let public = policy_group.verify_record(&record).map_err(|error| error.to_string())?;
            let key =
                SigningKey { public: &public, generation: record.generation.0, epoch: record.key_epoch };
            let (digest, tokens) = (&request.digest.0, &request.tokens);
            let signed = fleet.sign(&session, &key, digest, tokens, &request.candidates, |_| Ok(())).await;
            serde_json::to_string(&signed.map_err(api)?).map_err(|error| error.to_string())
        }
        "purge" => {
            let purged = fleet.purge(&store).await.map_err(api)?;
            serde_json::to_string(&purged.backups_missing).map_err(|error| error.to_string())
        }
        _ => Err("unknown command".into()),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(output) => {
            println!("{output}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
