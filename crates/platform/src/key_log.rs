// SPDX-License-Identifier: AGPL-3.0-only
//! Start-up refusal of `SSLKEYLOGFILE`: `rustls` writes the TLS session secrets
//! of each handshake to the file it names when a `KeyLogFile` is configured,
//! and anyone who reads that file decrypts the recorded traffic. Refusing to
//! start while the variable is present closes that path for every binary
//! through this one module, before any transport exists.
//!
//! The dependency is real: the release of `libp2p-tls` always sets
//! `rustls::KeyLogFile` in both its client and server builders, with no option
//! to turn it off. The copy the product builds, `vendor/libp2p-tls`, sets no
//! key log; this refusal stays as the second lock.
//! `libp2p_tls_is_the_reviewed_version` fails when the locked `libp2p-tls`
//! version changes or comes from a registry, so an upgrade or a lost patch
//! entry forces a re-read. The variable counts as
//! present when set at all, even empty; its value is a file path, treated as
//! sensitive, and never read into a message. Notes: ADR 0004 section 13.6,
//! `key_log.rs`.

use std::{ffi::OsStr, fmt};

/// The environment variable that tells TLS libraries where to write session
/// secrets (the NSS key log format, honoured by `rustls::KeyLogFile`).
pub const KEY_LOG_ENV: &str = "SSLKEYLOGFILE";

/// `SSLKEYLOGFILE` is set, so the process must not start.
///
/// The error carries no data: the variable's value never reaches a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLogEnvSet;

impl fmt::Display for KeyLogEnvSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the {KEY_LOG_ENV} environment variable is set; refusing to start because \
             TLS session secrets could be written to that file. Unset {KEY_LOG_ENV} and \
             start again"
        )
    }
}

impl std::error::Error for KeyLogEnvSet {}

/// Refuses to continue when `SSLKEYLOGFILE` is present in this process's
/// environment. Call it in `main` before any transport or TLS configuration is
/// built.
///
/// On `wasm32-unknown-unknown` there is no process environment and this always
/// succeeds.
///
/// # Errors
///
/// [`KeyLogEnvSet`] when the variable is set, whatever its value.
pub fn refuse_key_log_env() -> Result<(), KeyLogEnvSet> {
    check_key_log_value(std::env::var_os(KEY_LOG_ENV).as_deref())
}

/// The decision behind [`refuse_key_log_env`], on the variable's value
/// (`None` when it is unset). Present means refused, even when empty.
fn check_key_log_value(value: Option<&OsStr>) -> Result<(), KeyLogEnvSet> {
    match value {
        None => Ok(()),
        Some(_) => Err(KeyLogEnvSet),
    }
}

#[cfg(test)]
mod tests {
    use pigeon_test_support::child_test::run_child_test;

    use super::*;

    /// Marker that makes [`child_reports_the_real_environment`] do its work;
    /// without it that test is a no-op, so a normal run does not depend on the
    /// environment of the developer's shell.
    const CHILD_MARKER: &str = "PIGEON_KEY_LOG_CHILD";
    const CHILD_TEST: &str = "key_log::tests::child_reports_the_real_environment";

    /// The `libp2p-tls` version whose vendored copy was reviewed: the copy
    /// installs no key log, while the release installs `rustls::KeyLogFile`,
    /// which reads `SSLKEYLOGFILE`. `platform` cannot depend on libp2p, so the
    /// lock file is read as text.
    const REVIEWED_LIBP2P_TLS_VERSION: &str = "0.7.0";

    /// The `libp2p-tls` packages listed in `lock_text`: the version of each, and
    /// whether it has a `source`, which a path package (the copy) does not.
    fn locked_libp2p_tls(lock_text: &str) -> Vec<(String, bool)> {
        let mut versions = Vec::new();
        let mut lines = lock_text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"libp2p-tls\"" {
                continue;
            }
            let version = lines
                .next()
                .and_then(|next| next.strip_prefix("version = \""))
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or_else(|| panic!("`libp2p-tls` entry has no version line"));
            let from_registry = lines
                .next()
                .is_some_and(|next| next.starts_with("source ="));
            versions.push((version.to_owned(), from_registry));
        }
        versions
    }

    fn assert_libp2p_tls_reviewed(lock_text: &str, reviewed: &str) {
        let versions = locked_libp2p_tls(lock_text);
        assert!(
            !versions.is_empty(),
            "libp2p-tls is missing from Cargo.lock; if libp2p dropped it, review whether \
             the SSLKEYLOGFILE start-up guard in key_log.rs is still needed"
        );
        assert!(
            versions.iter().all(|(version, _)| version == reviewed),
            "locked libp2p-tls {versions:?} differs from the reviewed {reviewed}. \
             The release of libp2p-tls installs rustls::KeyLogFile (reads SSLKEYLOGFILE). \
             Re-read its key_log use in src/lib.rs, confirm that the vendored copy sets no key \
             log and the start-up guard in key_log.rs stays, then update \
             REVIEWED_LIBP2P_TLS_VERSION"
        );
        assert!(
            versions.iter().all(|(_, from_registry)| !from_registry),
            "locked libp2p-tls comes from a registry and not from vendor/libp2p-tls: the \
             release installs a key log and offers classical key exchange groups. Put the \
             `[patch.crates-io]` entry back"
        );
    }

    #[test]
    fn libp2p_tls_is_the_reviewed_version() {
        let lock_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
        let lock_text = std::fs::read_to_string(lock_path).expect("read the workspace Cargo.lock");
        assert_libp2p_tls_reviewed(&lock_text, REVIEWED_LIBP2P_TLS_VERSION);
    }

    #[test]
    #[should_panic(expected = "differs from the reviewed")]
    fn a_changed_libp2p_tls_version_demands_a_review() {
        let lock = "[[package]]\nname = \"libp2p-tls\"\nversion = \"0.8.0\"\n";
        assert_libp2p_tls_reviewed(lock, "0.7.0");
    }

    #[test]
    #[should_panic(expected = "comes from a registry")]
    fn a_libp2p_tls_from_a_registry_demands_the_vendored_copy() {
        let lock =
            "[[package]]\nname = \"libp2p-tls\"\nversion = \"0.7.0\"\nsource = \"registry+x\"\n";
        assert_libp2p_tls_reviewed(lock, "0.7.0");
    }

    #[test]
    #[should_panic(expected = "missing from Cargo.lock")]
    fn a_missing_libp2p_tls_entry_fails_loudly() {
        assert_libp2p_tls_reviewed(
            "[[package]]\nname = \"other\"\nversion = \"1.0.0\"\n",
            "0.7.0",
        );
    }

    #[test]
    fn an_unset_variable_is_accepted() {
        assert_eq!(check_key_log_value(None), Ok(()));
    }

    #[test]
    fn a_set_variable_is_refused() {
        assert_eq!(
            check_key_log_value(Some(OsStr::new("/tmp/keys.log"))),
            Err(KeyLogEnvSet)
        );
    }

    #[test]
    fn an_empty_variable_is_refused() {
        assert_eq!(check_key_log_value(Some(OsStr::new(""))), Err(KeyLogEnvSet));
    }

    #[test]
    fn the_message_names_the_variable_and_never_its_value() {
        let message = KeyLogEnvSet.to_string();
        assert!(message.contains("SSLKEYLOGFILE"), "{message}");
        assert!(message.contains("refusing to start"), "{message}");
        assert!(!message.contains('/'), "no path in the message: {message}");
    }

    /// Runs only inside the child process started by the test below; prints
    /// the outcome of the real environment read.
    #[test]
    fn child_reports_the_real_environment() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let verdict = match refuse_key_log_env() {
            Ok(()) => "accepted",
            Err(KeyLogEnvSet) => "refused",
        };
        println!("KEY-LOG-VERDICT={verdict}");
    }

    /// Re-runs this test binary with a controlled environment, because setting
    /// a variable in-process needs `unsafe` (`std::env::set_var`) and this crate
    /// forbids it. The unset run is the negative control: the same child
    /// reports "accepted", so "refused" comes from the variable.
    fn child_verdict(key_log: Option<&str>) -> String {
        let output = match key_log {
            Some(value) => run_child_test(
                CHILD_TEST,
                &[(CHILD_MARKER, "1"), (KEY_LOG_ENV, value)],
                &[],
            ),
            None => run_child_test(CHILD_TEST, &[(CHILD_MARKER, "1")], &[KEY_LOG_ENV]),
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| {
                // libtest prints `test <name> ... ` on the same line first.
                let (_, verdict) = line.split_once("KEY-LOG-VERDICT=")?;
                verdict.split_whitespace().next().map(str::to_owned)
            })
            .unwrap_or_else(|| panic!("child printed no verdict: {output:?}"))
    }

    #[test]
    fn refuse_key_log_env_reads_the_process_environment() {
        assert_eq!(child_verdict(None), "accepted");
        assert_eq!(child_verdict(Some("/tmp/keys.log")), "refused");
        assert_eq!(child_verdict(Some("")), "refused");
    }
}
