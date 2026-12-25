//! Process settings that must be active before the first secret is in memory. REQ-SEC-008, 017, 018, 026

/// The smallest accepted memory lock limit in bytes.
pub const MIN_MEMLOCK: u64 = 256 << 20;

#[cfg(target_os = "linux")]
pub fn apply() -> Result<(), String> {
    use nix::sys::{
        mman::{MlockAllFlags, mlockall},
        prctl::{get_dumpable, set_dumpable},
        resource::{Resource, getrlimit, setrlimit},
    };
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(|error| format!("cannot disable core dumps: {error}"))?;
    set_dumpable(false)
        .map_err(|error| format!("cannot disable memory access by other processes: {error}"))?;
    let core = getrlimit(Resource::RLIMIT_CORE).map_err(|error| error.to_string())?;
    if core != (0, 0) || get_dumpable() != Ok(false) {
        return Err("core dumps are still enabled".into());
    }
    let (limit, _) = getrlimit(Resource::RLIMIT_MEMLOCK).map_err(|error| error.to_string())?;
    if limit < MIN_MEMLOCK {
        return Err(format!("the memory lock limit is {limit} bytes, but {MIN_MEMLOCK} are necessary"));
    }
    mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE)
        .map_err(|error| format!("cannot lock the memory: {error}"))
}

#[cfg(not(target_os = "linux"))]
pub fn apply() -> Result<(), String> {
    Err("the signer node runs only on Linux".into())
}
