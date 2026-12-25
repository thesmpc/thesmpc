//! The command line of the signer node.
#![forbid(unsafe_code)]

/// Overwrites every freed block with zero bytes. REQ-LANG-025
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

fn main() -> std::process::ExitCode {
    smpc_signer::cli::main(smpc_signer::NoHook)
}
