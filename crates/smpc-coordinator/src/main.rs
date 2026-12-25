//! The coordinator service. It relays packages between signer nodes and holds no key material. REQ-ARCH-002
#![forbid(unsafe_code)]

mod cli;
mod config;
mod db;
mod monitor;
mod service;

fn main() -> std::process::ExitCode {
    cli::main()
}
