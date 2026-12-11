// SPDX-License-Identifier: AGPL-3.0-only
//! `Dioxus` UI (desktop and web from the same code).
//!
//! Placeholder. The library holds the start-up guards and what the binary prints
//! at start so tests can reach them; the binary calls [`secure_start`] first.

use std::io::Write;

use pigeon_platform::{Hardening, StartupError, secure_process};

/// The process guards of the client, in the order of ADR 0013 section 3.7: the
/// call the binary makes first, with the generator check of `pigeon-sdk`.
///
/// # Errors
/// [`StartupError`] when a guard other than the generator check fails; the
/// process must exit.
pub fn secure_start() -> Result<Hardening, StartupError> {
    secure_process(pigeon_sdk::check_generator)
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
