// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the node binary runs before anything else (PS-097).
//!
//! Order matters: [`secure_process`] runs first in `main`, before the async
//! runtime starts its worker threads (`harden_process` asks to run before any
//! thread exists) and before any transport is built (a `SSLKEYLOGFILE` read by
//! `rustls` must never find a configured key log).

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

/// Why the node refused to start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// This platform is not admitted (`pigeon_platform::target_gate`), or core
    /// dumps could not be disabled (spec §3.4.4); the node holds secrets.
    #[error(transparent)]
    Harden(#[from] HardenError),
    /// `SSLKEYLOGFILE` is set; TLS session secrets could reach a file.
    #[error(transparent)]
    KeyLog(#[from] KeyLogEnvSet),
}

/// Refuses a platform that is not admitted and disables core dumps (both in
/// `harden_process`), then refuses a `SSLKEYLOGFILE` environment.
///
/// Returns what the hardening did, so `main` can log an unsupported platform
/// once the logger exists.
///
/// # Errors
///
/// [`StartupError`] when either guard fails; the node must exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_platform::refuse_key_log_env()?;
    Ok(hardening)
}

#[cfg(test)]
mod target_tests;
