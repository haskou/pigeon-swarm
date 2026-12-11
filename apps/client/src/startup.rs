// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the client runs before anything else.
//!
//! [`secure_start`] is the first call of `main`: core dumps are disabled
//! before any thread or secret exists, the random generator is checked before
//! a seed can be drawn from it, and `SSLKEYLOGFILE` is refused before a
//! transport or TLS configuration is built (spec section 3.4.4).
//!
//! [`install_panic_hook`] is the second: from there on a panic of any thread
//! prints one fixed line. The message of a panic is text of whatever panicked,
//! and the thread of the account library holds a password and a seed.

use std::fmt;
use std::io::Write;

use pigeon_platform::Hardening;

use crate::webview_env::{WebviewSwitchSet, refuse_switches};

/// Why the client refused to start.
///
/// Written by hand, not with `thiserror`: the client has no `thiserror`
/// dependency.
#[derive(Debug)]
pub enum StartupError {
    /// A process guard of `pigeon-platform` failed: the platform is not
    /// admitted, core dumps could not be disabled, or `SSLKEYLOGFILE` is set.
    Process(pigeon_platform::StartupError),
    /// A switch of the webview that weakens its sandbox or opens an inspector is set.
    WebviewSwitch(WebviewSwitchSet),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(err) => err.fmt(f),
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
            Self::Process(err) => err.source(),
            Self::WebviewSwitch(err) => err.source(),
        }
    }
}

impl From<pigeon_platform::StartupError> for StartupError {
    fn from(err: pigeon_platform::StartupError) -> Self {
        Self::Process(err)
    }
}

impl From<WebviewSwitchSet> for StartupError {
    fn from(err: WebviewSwitchSet) -> Self {
        Self::WebviewSwitch(err)
    }
}

/// The process guards of `pigeon-platform` in the order of ADR 0013 section
/// 3.7, with the generator check of `pigeon-sdk`, then the refusal of the
/// webview switches of [`crate::webview_env::REFUSED`].
///
/// The client makes a seed, so the generator is checked before anything can
/// draw from it. A refused generator is not an error value: the check ends
/// the process with an abort and one fixed line, and no caller can swallow it.
///
/// Returns what the hardening did, so `main` can report an unsupported
/// platform once with [`report_hardening`].
///
/// # Errors
/// [`StartupError`] when a guard other than the generator check fails; the
/// process must exit.
pub fn secure_start() -> Result<Hardening, StartupError> {
    let hardening = pigeon_platform::secure_process(pigeon_sdk::check_generator)?;
    refuse_switches(|name| std::env::var_os(name))?;
    Ok(hardening)
}

/// The line written once when the platform cannot disable core dumps. A
/// constant: no environment value and no secret reaches it.
pub const UNSUPPORTED_HARDENING_LINE: &str =
    "pigeon-client: this platform cannot disable core dumps for the process\n";

/// Writes [`UNSUPPORTED_HARDENING_LINE`] to `out` when `hardening` is
/// [`Hardening::Unsupported`], and nothing otherwise.
///
/// The write result is ignored: a closed standard error must not stop the
/// start (ADR 0013 section 3.6).
pub fn report_hardening(hardening: Hardening, out: &mut impl Write) {
    match hardening {
        Hardening::Unsupported => {
            let _ = out.write_all(UNSUPPORTED_HARDENING_LINE.as_bytes());
        }
        Hardening::CoreDumpsDisabled => {}
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsupported_platform_writes_the_one_fixed_line() {
        let mut out = Vec::new();

        report_hardening(Hardening::Unsupported, &mut out);

        assert_eq!(
            out,
            b"pigeon-client: this platform cannot disable core dumps for the process\n"
        );
    }

    #[test]
    fn disabled_core_dumps_write_nothing() {
        let mut out = Vec::new();

        report_hardening(Hardening::CoreDumpsDisabled, &mut out);

        assert_eq!(out, Vec::<u8>::new());
    }

    #[test]
    fn a_closed_standard_error_does_not_stop_the_start() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        report_hardening(Hardening::Unsupported, &mut Closed);
    }
}
