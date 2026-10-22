// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the CLI runs before anything else (PS-097, PS-016).
//!
//! Order matters: [`secure_process`] is the first call of `main`, before the
//! command line is parsed, before the async runtime starts its worker threads
//! (`harden_process` asks to run before any thread exists) and before any
//! transport is built (a `SSLKEYLOGFILE` read by a TLS stack must never find a
//! configured key log).

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

/// Why the CLI refused to start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// Core dumps could not be disabled (spec section 3.4.4); the CLI holds a seed.
    #[error(transparent)]
    Harden(#[from] HardenError),
    /// `SSLKEYLOGFILE` is set; TLS session secrets could reach a file.
    #[error(transparent)]
    KeyLog(#[from] KeyLogEnvSet),
}

/// Disables core dumps, then refuses a `SSLKEYLOGFILE` environment.
///
/// Returns what the hardening did, so `main` can log an unsupported platform
/// once the logger exists.
///
/// # Errors
/// [`StartupError`] when either guard fails; the process must exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_platform::refuse_key_log_env()?;
    Ok(hardening)
}
