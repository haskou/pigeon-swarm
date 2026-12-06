// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the node binary runs before anything else.
//!
//! Order matters: [`secure_process`] runs first in `main`, before the command
//! line is read, before the async runtime starts its worker threads
//! (`harden_process` asks to run before any thread exists) and before any
//! transport is built (a `SSLKEYLOGFILE` read by `rustls` must never find a
//! configured key log). Inside it, core dumps go off first, because the
//! generator check that follows ends the process with an abort when the
//! operating-system generator is broken (ADR 0013 sections 3.6 and 3.7);
//! `harden_process` draws nothing, so it can run before the check. The check
//! precedes every draw of the node: the `libp2p` identity (ADR 0013 row 18),
//! the Noise, QUIC and TLS keys and the challenge nonces.

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

/// Why the node refused to start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// This platform is not admitted (`pigeon_platform::target_gate`), or core
    /// dumps could not be disabled (ADR 0001 section 2.7.2 item 4); the node
    /// holds secrets.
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
/// the node, so no caller can swallow it.
///
/// # Errors
///
/// [`StartupError`] when either of the two other guards fails; the node must
/// exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_crypto::random::check_generator();
    pigeon_platform::refuse_key_log_env()?;
    Ok(hardening)
}
