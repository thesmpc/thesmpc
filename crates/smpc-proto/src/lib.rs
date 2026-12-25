//! Wire types, policy, transport, and session drivers of THESMPC.
#![forbid(unsafe_code)]

pub mod audit;
pub mod bundle;
pub mod client;
pub mod driver;
mod error;
pub mod files;
pub mod generation;
mod hex;
pub mod log;
pub mod policy;
pub mod proof;
pub mod server;
pub mod tls;
pub mod wire;

pub use error::{ApiError, ErrorCode};
pub use hex::{Hex, HexArray};

/// The Git commit of this build, or `unknown`.
pub const GIT_COMMIT: &str = match option_env!("SMPC_GIT_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The largest `message_digest`. REQ-SIGN-043
pub const MAX_DIGEST_LEN: usize = 1024;
/// The largest body of the public API. REQ-CRYP-005
pub const MAX_PUBLIC_BODY: usize = 131_072;
/// The largest body of the internal API. REQ-CRYP-016
pub const MAX_INTERNAL_BODY: usize = 524_288;
