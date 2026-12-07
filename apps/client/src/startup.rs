// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the client runs before anything else.
//!
//! [`secure_process`] is the first call of `main`: core dumps are disabled
//! before any thread or secret exists, the random generator is checked before
//! a seed can be drawn from it, and `SSLKEYLOGFILE` is refused before a
//! transport or TLS configuration is built (spec section 3.4.4).
//!
//! [`install_panic_hook`] is the second: from there on a panic of any thread
//! prints one fixed line. The message of a panic is text of whatever panicked,
//! and the thread of the account library holds a password and a seed.

use std::fmt;
use std::io::Write;

use pigeon_platform::{HardenError, Hardening, KeyLogEnvSet};

use crate::webview_env::{WebviewSwitchSet, refuse_switches};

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
    /// A switch of the webview that weakens its sandbox or opens an inspector is set.
    WebviewSwitch(WebviewSwitchSet),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Harden(err) => err.fmt(f),
            Self::KeyLog(err) => err.fmt(f),
            Self::WebviewSwitch(err) => err.fmt(f),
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
            Self::WebviewSwitch(err) => err.source(),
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

impl From<WebviewSwitchSet> for StartupError {
    fn from(err: WebviewSwitchSet) -> Self {
        Self::WebviewSwitch(err)
    }
}

/// Disables core dumps, runs the start-up health check of the random
/// generator, then refuses a `SSLKEYLOGFILE` environment and the switches of
/// the webview of [`crate::webview_env::REFUSED`].
///
/// The client makes a seed, so the generator is checked before anything can
/// draw from it. Core dumps go off first: a refused generator is not an error
/// value, the check ends the process with an abort and one fixed line, and no
/// caller can swallow it.
///
/// Returns what the hardening did, so `main` can report an unsupported
/// platform once.
///
/// # Errors
/// [`StartupError`] when either of the two other guards fails; the process
/// must exit.
pub fn secure_process() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::harden_process()?;
    pigeon_sdk::check_generator();
    pigeon_platform::refuse_key_log_env()?;
    refuse_switches(|name| std::env::var_os(name))?;
    Ok(hardening)
}

/// The one line a panic prints on the error stream.
pub const PANIC_LINE: &str = "pigeon-client: internal error";

/// Replaces the panic hook of the process with one that prints
/// [`PANIC_LINE`] and nothing else: no message of the panic, no file, no line
/// and no thread name. It holds for every thread, also for the one of the
/// account library.
///
/// What a panic does after the hook is unchanged: the thread unwinds, and the
/// process ends when the thread was the main one.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        // A write that fails is left alone: the hook itself must not panic.
        let _ = writeln!(std::io::stderr(), "{PANIC_LINE}");
    }));
}
