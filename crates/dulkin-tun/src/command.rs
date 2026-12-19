//! Running the system tools that configure network interfaces.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Runs a program and fails with its stderr unless it exits successfully.
pub fn run(program: impl AsRef<OsStr>, args: &[&str]) -> io::Result<()> {
    let program = program.as_ref();
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::other(format!("{}: {e}", program.to_string_lossy())))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(io::Error::other(format!(
        "{} {} failed: {stderr}",
        program.to_string_lossy(),
        args.join(" ")
    )))
}

/// First candidate that can run: an existing path or a bare name found in `PATH`. Falls back
/// to the last candidate, so the error names a plausible program.
pub fn locate(candidates: &[&str]) -> PathBuf {
    candidates
        .iter()
        .map(Path::new)
        .find(|candidate| runnable(candidate))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(candidates[candidates.len() - 1]))
}

fn runnable(candidate: &Path) -> bool {
    if candidate.components().count() > 1 {
        return candidate.exists();
    }
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(candidate).is_file()))
}
