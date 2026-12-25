//! Files and prompts that the signer node and the tools share.

use std::{
    io::{BufRead, IsTerminal, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// Writes a new file with mode 600 and syncs it with its directory. An existing file is an error.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
    let mut file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(wrong)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        // Half a file helps nobody, and it would stop a repeated command.
        return Err(std::fs::remove_file(path).map_or_else(wrong, |()| wrong(error)));
    }
    let parent =
        path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent).and_then(|directory| directory.sync_all()).map_err(wrong)
}

/// Reads one secret line from the terminal, or from standard input if that is not a terminal.
pub fn read_secret(prompt: &str, twice: bool) -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    let secret = if stdin.is_terminal() {
        let ask = |prompt: &str| {
            rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(|error| error.to_string())
        };
        let secret = ask(prompt)?;
        if twice && *ask("Again: ")? != *secret {
            return Err("the two inputs differ".into());
        }
        secret
    } else {
        let mut line = Zeroizing::new(String::new());
        stdin.lock().read_line(&mut line).map_err(|error| error.to_string())?;
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned())
    };
    if secret.is_empty() { Err("the input is empty".into()) } else { Ok(secret) }
}
