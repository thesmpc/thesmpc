//! Creates approver keys and signs approval tokens.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use smpc_crypto::{
    aead,
    encoding::{Writer, to_hex, valid_key_id},
    kdf::{SALT_LEN, derive_key},
    random_bytes,
    token::{Algorithm, Approver, ApproverKey},
};
use smpc_proto::{
    Hex, HexArray, VERSION,
    bundle::Bundle,
    files::{read_secret, write_file},
    log, wire,
};
use smpc_tools::{Message, finish, read_json, suite_names, text};
use std::{
    io::{BufRead, Write},
    path::PathBuf,
    process::ExitCode,
};

#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

const KEY_TAG: &[u8] = b"THESMPC-v1.1-approver-key";

#[derive(Parser)]
#[command(name = "smpc-approve", version = VERSION, about = "Approve signatures of THESMPC")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an approver key under a passphrase, and its public bundle
    ///
    /// It asks for the passphrase twice on the terminal. If standard input is not a terminal, it reads the passphrase as
    /// one line from there.
    Keygen {
        /// The name of the approver, the `iss` claim of every token
        #[arg(long)]
        iss: String,
        /// `ML-DSA-65`, or `Ed25519` for key groups without ML-DSA only
        #[arg(long, default_value = "ML-DSA-65")]
        alg: String,
        /// The new key file
        #[arg(long)]
        key: PathBuf,
        /// The new bundle file
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Show what a token approves, ask for confirmation, and print the signed token
    ///
    /// It asks for the word `yes` and the passphrase on the terminal. If standard input is not a terminal, it reads them
    /// as two lines from there, first `yes` and then the passphrase.
    Sign {
        /// The key file of the approver
        #[arg(long)]
        key: PathBuf,
        /// The service name of the policy
        #[arg(long)]
        service_name: String,
        /// The name of the key group
        #[arg(long)]
        key_id: String,
        /// The suite of the key group
        #[arg(long, value_parser = suite_names())]
        suite: String,
        #[command(flatten)]
        message: Message,
        /// The time in seconds until the token expires
        #[arg(long, default_value_t = 900)]
        lifetime_seconds: u64,
    },
}

/// The file of an approver key. The seed is encrypted, and the other fields are bound to it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    iss: String,
    alg: String,
    salt: HexArray<SALT_LEN>,
    sealed_seed: Hex,
}

impl KeyFile {
    fn bound(iss: &str, alg: &str) -> Vec<u8> {
        Writer::new(KEY_TAG).lp(iss.as_bytes()).lp(alg.as_bytes()).finish()
    }

    fn open(&self, passphrase: &str) -> Result<ApproverKey, String> {
        let key = derive_key(passphrase.as_bytes(), &self.salt.0).map_err(text)?;
        let seed = aead::open(&key, &Self::bound(&self.iss, &self.alg), &self.sealed_seed.0)
            .map_err(|_| "the passphrase or the key file is wrong")?;
        ApproverKey::from_seed(self.alg.parse().map_err(text)?, seed.expose_secret()).map_err(text)
    }
}

fn main() -> ExitCode {
    finish("smpc-approve", run(Cli::parse().command))
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Keygen { iss, alg, key: path, bundle } => {
            let algorithm: Algorithm = alg.parse().map_err(text)?;
            let key = ApproverKey::generate(algorithm).map_err(text)?;
            Approver::new(&iss, algorithm, &key.public()).map_err(text)?;
            let passphrase = read_secret("New passphrase of the approver key: ", true)?;
            let salt = random_bytes().map_err(text)?;
            let master = derive_key(passphrase.as_bytes(), &salt).map_err(text)?;
            let alg = algorithm.name().to_owned();
            let sealed = aead::seal(&master, &KeyFile::bound(&iss, &alg), key.seed().expose_secret());
            let sealed_seed = Hex(sealed.map_err(text)?);
            let file = KeyFile { iss: iss.clone(), alg: alg.clone(), salt: HexArray(salt), sealed_seed };
            write_file(&path, &wire::encode(&file).map_err(text)?)?;
            let public = Bundle::Approver { iss, alg, public_key: Hex(key.public()) };
            write_file(&bundle, public.to_text().as_bytes())?;
            eprintln!("Wrote {} and {}.", path.display(), bundle.display());
            eprintln!("Send only the bundle to the operators of the signer nodes.");
            Ok(())
        }
        Command::Sign { key, service_name, key_id, suite, message, lifetime_seconds } => {
            let suite = wire::suite(&suite).map_err(text)?;
            if !valid_key_id(&key_id) {
                return Err("the key ID is invalid".into());
            }
            let file: KeyFile = read_json(&key)?;
            let digest = message.digest()?;
            eprintln!("Approver:  {} ({})", file.iss, file.alg);
            eprintln!("Service:   {service_name}");
            eprintln!("Key group: {key_id}");
            eprintln!("Suite:     {}", suite.id());
            eprintln!("Digest:    {}", message.describe(&digest));
            eprintln!("Lifetime:  {lifetime_seconds} seconds");
            eprint!("Type yes to approve one signature over this digest: ");
            std::io::stderr().flush().map_err(text)?;
            let mut answer = String::new();
            std::io::stdin().lock().read_line(&mut answer).map_err(text)?;
            if answer.trim_end() != "yes" {
                return Err("not approved".into());
            }
            let key = file.open(&read_secret("Passphrase of the approver key: ", false)?)?;
            let now = log::now();
            let jti: [u8; 16] = random_bytes().map_err(text)?;
            let claims = json!({
                "iss": file.iss,
                "aud": service_name,
                "jti": to_hex(&jti),
                "iat": now,
                "exp": now.saturating_add(lifetime_seconds),
                "key_id": key_id,
                "suite_id": suite.id(),
                "digest": to_hex(&digest),
            });
            let Value::Object(claims) = claims else { return Err("the claims are not an object".into()) };
            println!("{}", key.issue(&claims).map_err(text)?);
            Ok(())
        }
    }
}
