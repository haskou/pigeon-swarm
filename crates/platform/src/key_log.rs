// SPDX-License-Identifier: AGPL-3.0-only
//! Start-up refusal of `SSLKEYLOGFILE` (card PS-097).
//!
//! `rustls` (used by libp2p QUIC and by every TLS connection) writes the TLS
//! session secrets of each handshake to the file named by `SSLKEYLOGFILE`
//! when a `KeyLogFile` is configured. Anyone who reads that file can decrypt
//! the recorded transport traffic. No Pigeon process configures a key log on
//! purpose, but a dependency or a future change could; refusing to start while
//! the variable is present closes that path for every binary through one
//! implementation (this module), before any transport exists.
//!
//! The variable counts as present when it is set at all, even to an empty
//! string. Its value is never read into a message: it is a file path and is
//! treated as sensitive.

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
    use super::*;
    use std::process::Command;

    /// Marker that makes [`child_reports_the_real_environment`] do its work;
    /// without it that test is a no-op, so a normal run does not depend on the
    /// environment of the developer's shell.
    const CHILD_MARKER: &str = "PIGEON_PS097_KEY_LOG_CHILD";
    const CHILD_TEST: &str = "key_log::tests::child_reports_the_real_environment";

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
        println!("PS097-VERDICT={verdict}");
    }

    /// Re-runs this test binary with a controlled environment, because setting
    /// a variable in-process needs `unsafe` (`std::env::set_var`) and this crate
    /// forbids it. The unset run is the negative control: the same child
    /// reports "accepted", so "refused" comes from the variable.
    fn child_verdict(key_log: Option<&str>) -> String {
        let mut command = Command::new(std::env::current_exe().expect("test binary path"));
        command
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_MARKER, "1");
        match key_log {
            Some(value) => command.env(KEY_LOG_ENV, value),
            None => command.env_remove(KEY_LOG_ENV),
        };
        let output = command.output().expect("run the child test");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| {
                // libtest prints `test <name> ... ` on the same line first.
                let (_, verdict) = line.split_once("PS097-VERDICT=")?;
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
