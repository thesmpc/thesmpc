//! The signer node of THESMPC.
#![forbid(unsafe_code)]

pub mod api;
pub mod backup;
pub mod cli;
pub mod config;
pub mod credential;
pub mod harden;
pub mod node;
pub mod store;

use smpc_proto::{ApiError, ErrorCode};

/// Places in the program where a test build can stop the process. The release build uses [`NoHook`].
pub trait Hook: Send + 'static {
    fn at(&self, point: &'static str);

    /// The time limits of the sessions.
    fn limits(&self) -> node::Limits {
        node::Limits::default()
    }
}

/// Does nothing. The compiler removes every call and every point name.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHook;

impl Hook for NoHook {
    #[inline(always)]
    fn at(&self, _: &'static str) {}
}

/// Hides the cause of a storage fault from the caller and writes it to the log.
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn storage(error: rusqlite::Error) -> ApiError {
    smpc_proto::log::message("storage_error", &error.to_string());
    ErrorCode::StorageSync.into()
}

pub(crate) fn internal<E>(_: E) -> ApiError {
    ErrorCode::Internal.into()
}
