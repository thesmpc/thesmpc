//! Parts that the three tools share.
#![forbid(unsafe_code)]

use clap::{Args, builder::PossibleValuesParser};
use serde::de::DeserializeOwned;
use smpc_crypto::{
    Suite,
    encoding::{from_hex, to_hex},
    sha512,
};
use smpc_proto::MAX_DIGEST_LEN;
use std::{path::Path, path::PathBuf, process::ExitCode};

/// Prints the error of a tool and returns its exit status.
pub fn finish(tool: &str, result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{tool}: {error}");
            ExitCode::FAILURE
        }
    }
}

pub fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Accepts only the names of the suites. The help text and the error message then list them.
#[must_use]
pub fn suite_names() -> PossibleValuesParser {
    PossibleValuesParser::new(Suite::ALL.map(Suite::id))
}

/// Reads a JSON file. A member that appears twice is an error.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    smpc_proto::wire::parse(&bytes).map_err(|_| format!("{}: the content is invalid", path.display()))
}

/// The message of a signature: its digest, or a file that the tool hashes.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct Message {
    /// The message digest as hexadecimal text, 1 to 1024 bytes
    #[arg(long)]
    digest: Option<String>,
    /// Use the SHA-512 hash of this file as the message digest
    #[arg(long)]
    file: Option<PathBuf>,
}

impl Message {
    pub fn digest(&self) -> Result<Vec<u8>, String> {
        let digest = match (&self.digest, &self.file) {
            (Some(digest), _) => {
                from_hex(digest).map_err(|_| "the digest is not lowercase hexadecimal text")?
            }
            (None, Some(path)) => {
                sha512(&std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?).to_vec()
            }
            (None, None) => return Err("a digest or a file is necessary".into()),
        };
        if digest.is_empty() || digest.len() > MAX_DIGEST_LEN {
            return Err(format!("a digest has 1 to {MAX_DIGEST_LEN} bytes"));
        }
        Ok(digest)
    }

    /// Describes the message to a person.
    #[must_use]
    pub fn describe(&self, digest: &[u8]) -> String {
        self.file.as_ref().map_or_else(
            || to_hex(digest),
            |path| {
                format!("{}\nFile:      {} (the digest is its SHA-512 hash)", to_hex(digest), path.display())
            },
        )
    }
}
