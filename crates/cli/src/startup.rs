// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the CLI runs before anything else (PS-097, PS-016, PS-934).
//!
//! Order matters: [`secure_process`] is the first call of `main`, before the
//! command line is parsed, before the async runtime starts its worker threads
//! (`harden_process` asks to run before any thread exists) and before any
//! transport is built (a `SSLKEYLOGFILE` read by a TLS stack must never find a
//! configured key log). Inside it, core dumps go off first, because the
//! generator check that follows ends the process with an abort when the
//! operating-system generator is broken (ADR 0013 sections 3.6 and 3.7);
//! `harden_process` draws nothing, so it can run before the check.

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

/// Why the CLI refused to start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// This platform is not admitted (`pigeon_platform::target_gate`), or core
    /// dumps could not be disabled (spec section 3.4.4); the CLI holds a seed.
    #[error(transparent)]
    Harden(#[from] HardenError),
    /// `SSLKEYLOGFILE` is set; TLS session secrets could reach a file.
    #[error(transparent)]
    KeyLog(#[from] KeyLogEnvSet),
}

/// Refuses a platform that is not admitted and disables core dumps (both in
/// `harden_process`), runs the start-up health check of the random generator,
/// then refuses a `SSLKEYLOGFILE` environment.
///
/// Returns what the hardening did, so `main` can log an unsupported platform
/// once the logger exists.
///
/// A refused generator is not an error value: `check_generator` aborts the
/// process with the one fixed line of ADR 0013 section 3.6 and no prefix of
/// the CLI, so no caller can swallow it.
///
/// # Errors
/// [`StartupError`] when either of the two other guards fails; the process
/// must exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_sdk::check_generator();
    pigeon_platform::refuse_key_log_env()?;
    Ok(hardening)
}

#[cfg(test)]
mod target_tests;
