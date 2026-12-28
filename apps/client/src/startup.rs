// SPDX-License-Identifier: AGPL-3.0-only
//! Process guards the client runs before anything else.
//!
//! [`secure_start`] is the first call of `main`: core dumps are disabled
//! before any thread or secret exists, the random generator is checked before
//! a seed can be drawn from it, `SSLKEYLOGFILE` is refused before a transport
//! or TLS configuration is built (spec section 3.4.4), and the cryptographic
//! self-test passes before a key is handled (ADR 0001 section 2.15).
//!
//! [`install_panic_hook`] is the second: from there on a panic of any thread
//! prints one fixed line. The message of a panic is text of whatever panicked,
//! and the thread of the account library holds a password and a seed.

use std::io::Write;

use pigeon_platform::Hardening;
use pigeon_platform::ui_language::preferred_ui_languages;
use thiserror::Error;

use crate::text::Language;
use crate::webview_env::{WebviewSwitchSet, refuse_switches};

/// Why the client refused to start.
///
/// Each variant is transparent: its text is the text of the guard error, and
/// the chain continues with the cause of that error, so a chain printer shows
/// the text once.
#[derive(Debug, Error)]
pub enum StartupError {
    /// A process guard of `pigeon-platform` failed: the platform is not
    /// admitted, core dumps could not be disabled, `SSLKEYLOGFILE` is set, or
    /// the cryptographic self-test failed.
    #[error(transparent)]
    Process(#[from] pigeon_platform::StartupError),
    /// A switch of the webview that weakens its sandbox or opens an inspector is set.
    #[error(transparent)]
    WebviewSwitch(#[from] WebviewSwitchSet),
}

/// The process guards of `pigeon-platform` in the order of ADR 0013 section
/// 3.7, with the generator check and the self-test of `pigeon-sdk`, then the
/// refusal of the webview switches of [`crate::webview_env::REFUSED`].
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
    let hardening =
        pigeon_platform::secure_process(pigeon_sdk::check_generator, pigeon_sdk::self_test)?;
    refuse_switches(|name| std::env::var_os(name))?;
    Ok(hardening)
}

/// The longest locale name the start reads, in bytes. Real names (`es_MX.UTF-8`,
/// `en_US.UTF-8@euro`) are far shorter; a longer value counts as empty.
const MAX_LOCALE_BYTES: usize = 64;

/// The language the window starts in: the one the person chose and the
/// settings file keeps (`saved`), else that of the system when it is a
/// language the client ships, else English.
///
/// The system is asked only when nothing is saved. On macOS its list of
/// preferred languages decides; where that list has no usable name (always off
/// macOS), the locale names of the environment do, in the order of the
/// standard (`LC_ALL`, `LC_MESSAGES`, `LANG`). None of these names is shown or
/// kept. A value that is not text or is longer than 64 bytes counts as empty,
/// and only a language the client ships is ever the result.
#[must_use]
pub fn start_language(saved: Option<Language>) -> Language {
    let saved = saved_or_preferred(saved, preferred_ui_languages);
    start_language_from(saved, |name| std::env::var(name).ok())
}

/// The saved language, else the one the list of `preferred` names picks. The
/// first name that is not empty decides, also when the client does not ship
/// its language; with no such name there is no answer, and the environment is
/// asked next.
fn saved_or_preferred(
    saved: Option<Language>,
    preferred: impl FnOnce() -> Vec<String>,
) -> Option<Language> {
    saved.or_else(|| {
        let mut names = preferred();
        names.retain(|name| !name.is_empty() && name.len() <= MAX_LOCALE_BYTES);
        (!names.is_empty()).then(|| Language::from_locales(names.iter().map(String::as_str)))
    })
}

/// [`start_language`] over `variable`, which reads one environment variable.
fn start_language_from(
    saved: Option<Language>,
    variable: impl Fn(&str) -> Option<String>,
) -> Language {
    saved.unwrap_or_else(|| {
        let locales: Vec<String> = ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .map(|name| {
                variable(name)
                    .filter(|locale| locale.len() <= MAX_LOCALE_BYTES)
                    .unwrap_or_default()
            })
            .collect();
        Language::from_locales(locales.iter().map(String::as_str))
    })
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
    fn a_refused_webview_switch_keeps_its_own_text_and_its_own_chain() {
        use std::error::Error as _;

        let set = refuse_switches(|name| (name == "GTK_DEBUG").then(|| "1".into()))
            .expect_err("a refused variable is set");
        let text = set.to_string();

        let error = StartupError::from(set);

        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }

    #[test]
    fn the_saved_language_wins_over_the_language_of_the_system() {
        let language = start_language_from(Some(Language::ENGLISH), |_| Some("es_ES.UTF-8".into()));

        assert_eq!(language, Language::ENGLISH);
    }

    #[test]
    fn with_nothing_saved_the_system_decides_and_english_is_the_rest() {
        let spanish =
            start_language_from(None, |name| (name == "LANG").then(|| "es_MX.UTF-8".into()));
        let other =
            start_language_from(None, |name| (name == "LANG").then(|| "fr_FR.UTF-8".into()));
        let none = start_language_from(None, |_| None);

        assert_eq!(spanish, Language::SPANISH);
        assert_eq!(other, Language::ENGLISH);
        assert_eq!(none, Language::ENGLISH);
    }

    #[test]
    fn a_locale_of_exactly_the_limit_is_read_and_one_byte_more_counts_as_empty() {
        let padded = |bytes: usize| format!("es_{}", "x".repeat(bytes - 3));
        let at_limit = padded(MAX_LOCALE_BYTES);
        let over = padded(MAX_LOCALE_BYTES + 1);
        assert_eq!(at_limit.len(), MAX_LOCALE_BYTES);
        assert_eq!(over.len(), MAX_LOCALE_BYTES + 1);

        let read = start_language_from(None, |name| (name == "LC_ALL").then(|| at_limit.clone()));
        let skipped = start_language_from(None, |name| match name {
            "LC_ALL" => Some(over.clone()),
            "LANG" => Some("es_ES.UTF-8".into()),
            _ => None,
        });
        let alone = start_language_from(None, |name| (name == "LC_ALL").then(|| over.clone()));

        // The name at the limit is read and is Spanish; the longer one is skipped, so the next
        // variable decides, and with none left the start is English.
        assert_eq!(read, Language::SPANISH);
        assert_eq!(skipped, Language::SPANISH);
        assert_eq!(alone, Language::ENGLISH);
    }

    /// What the list `names` of the system picks when nothing is saved.
    fn preferred(names: &[&str]) -> Option<Language> {
        saved_or_preferred(None, || {
            names.iter().map(|name| (*name).to_owned()).collect()
        })
    }

    #[test]
    fn the_first_preferred_language_of_the_system_decides() {
        assert_eq!(preferred(&["es-ES", "en-GB"]), Some(Language::SPANISH));
        assert_eq!(preferred(&["en-GB", "es-ES"]), Some(Language::ENGLISH));
        assert_eq!(preferred(&["es-419"]), Some(Language::SPANISH));
    }

    #[test]
    fn a_first_preferred_language_the_client_does_not_ship_is_english() {
        assert_eq!(preferred(&["fr-FR", "es-ES"]), Some(Language::ENGLISH));
        assert_eq!(preferred(&["zh-Hans-CN"]), Some(Language::ENGLISH));
    }

    #[test]
    fn a_list_with_no_usable_name_leaves_the_choice_to_the_environment() {
        let over = format!("es-{}", "x".repeat(MAX_LOCALE_BYTES - 2));
        assert_eq!(over.len(), MAX_LOCALE_BYTES + 1);

        assert_eq!(preferred(&[]), None);
        assert_eq!(preferred(&[""]), None);
        assert_eq!(preferred(&[&over]), None);
        // The name after a skipped one decides.
        assert_eq!(preferred(&[&over, "en-GB"]), Some(Language::ENGLISH));
        assert_eq!(preferred(&["", "es-ES"]), Some(Language::SPANISH));

        let from_environment = start_language_from(preferred(&[]), |name| {
            (name == "LANG").then(|| "es_ES.UTF-8".into())
        });
        assert_eq!(from_environment, Language::SPANISH);
    }

    #[test]
    fn a_preferred_name_of_exactly_the_limit_is_read() {
        let at_limit = format!("es-{}", "x".repeat(MAX_LOCALE_BYTES - 3));
        assert_eq!(at_limit.len(), MAX_LOCALE_BYTES);

        assert_eq!(preferred(&[&at_limit]), Some(Language::SPANISH));
    }

    #[test]
    fn the_preferred_language_wins_over_the_environment() {
        let language = start_language_from(preferred(&["es-ES"]), |_| Some("en_US.UTF-8".into()));

        assert_eq!(language, Language::SPANISH);
    }

    #[test]
    fn with_a_saved_language_the_system_is_not_asked() {
        let language = saved_or_preferred(Some(Language::ENGLISH), || {
            panic!("the list of the system was read")
        });

        assert_eq!(language, Some(Language::ENGLISH));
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
