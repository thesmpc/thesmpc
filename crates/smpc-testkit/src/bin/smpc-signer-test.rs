//! The signer node with crash points and short time limits. It is a test program.
//!
//! `SMPC_TEST_CRASH` names a crash point, optionally with `:2` for the second time that the node reaches it.
//! `SMPC_TEST_KEY_SECONDS` and `SMPC_TEST_SIGN_SECONDS` replace the session limits.
#![forbid(unsafe_code)]

use smpc_signer::{Hook, node::Limits};
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

struct Crash {
    point: String,
    left: AtomicU32,
}

fn seconds(name: &str, default: Duration) -> Duration {
    std::env::var(name).ok().and_then(|value| value.parse().ok()).map_or(default, Duration::from_secs)
}

impl Hook for Crash {
    fn at(&self, point: &'static str) {
        if self.point == point && self.left.fetch_sub(1, Ordering::SeqCst) == 1 {
            eprintln!("test crash at {point}");
            std::process::abort();
        }
    }

    fn limits(&self) -> Limits {
        let default = Limits::default();
        Limits {
            key_session: seconds("SMPC_TEST_KEY_SECONDS", default.key_session),
            sign_session: seconds("SMPC_TEST_SIGN_SECONDS", default.sign_session),
        }
    }
}

fn main() -> std::process::ExitCode {
    let wanted = std::env::var("SMPC_TEST_CRASH").unwrap_or_default();
    let (point, count) = wanted.split_once(':').unwrap_or((&wanted, "1"));
    let left = AtomicU32::new(count.parse().unwrap_or(1));
    smpc_signer::cli::main(Crash { point: point.to_owned(), left })
}
