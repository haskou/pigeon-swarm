// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the client runs before anything else.
//!
//! [`secure_process`] is the first call of `main`: core dumps are disabled
//! before any thread or secret exists, and `SSLKEYLOGFILE` is refused before a
//! transport or TLS configuration is built (spec section 3.4.4).

use std::fmt;

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

/// Why the client refused to start.
///
/// Written by hand, not with `thiserror`: the client has no `thiserror`
/// dependency.
#[derive(Debug)]
pub enum StartupError {
    /// Core dumps could not be disabled (spec section 3.4.4); the client holds a seed.
    Harden(HardenError),
    /// `SSLKEYLOGFILE` is set; TLS session secrets could reach a file.
    KeyLog(KeyLogEnvSet),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Harden(err) => err.fmt(f),
            Self::KeyLog(err) => err.fmt(f),
        }
    }
}

/// Forwards the cause of the guard error and not the guard error itself, like
/// `#[error(transparent)]`: its text is already this error's text, so a chain
/// printer shows it once.
impl std::error::Error for StartupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Harden(err) => err.source(),
            Self::KeyLog(err) => err.source(),
        }
    }
}

impl From<HardenError> for StartupError {
    fn from(err: HardenError) -> Self {
        Self::Harden(err)
    }
}

impl From<KeyLogEnvSet> for StartupError {
    fn from(err: KeyLogEnvSet) -> Self {
        Self::KeyLog(err)
    }
}

/// Disables core dumps, then refuses a `SSLKEYLOGFILE` environment.
///
/// Returns what the hardening did, so `main` can report an unsupported
/// platform once.
///
/// # Errors
/// [`StartupError`] when either guard fails; the process must exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_platform::refuse_key_log_env()?;
    Ok(hardening)
}
