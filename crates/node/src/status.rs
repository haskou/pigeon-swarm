// SPDX-License-Identifier: AGPL-3.0-only
//! The node status: a few facts the running node publishes so that a separate
//! `pigeon-node health` process can judge it. The image has no shell, so a container
//! healthcheck can only run the binary itself; the running node writes this status to
//! one small file under its data directory and [`crate::health`] reads it back. It
//! holds counts, a flag and a timestamp, never an address, a key or a blob.
//!
//! The text format is tiny and strict (no `serde`): the header `pigeon-node-status
//! v1`, then `updated_unix_secs`, `listen_addresses`, `store_writable`, `admission`,
//! `registered_mailboxes`, `max_mailboxes`, `authenticated_peers`, `relay_bytes`,
//! `forwarded_bytes` and `forwarding_refused`, one `key=value` line each.
//! `admission` is `open` or `closed` (spec §4.5) and `max_mailboxes` is `0` exactly
//! when it is closed. Every key appears once; an unknown key, a duplicate, a blank
//! line or a wrong header is an error, so a stale or foreign file never reads as
//! healthy.

use pigeon_crypto::clock::Clock;

use crate::{config::MailboxAdmissionMode, millis::unix_secs};

/// Name of the status file inside the data directory.
pub const STATUS_FILE: &str = "node-status.txt";

/// Largest status file `health` will read. A real status is under 300 bytes;
/// the bound keeps a corrupt or hostile file from being loaded whole.
pub const MAX_STATUS_BYTES: u64 = 1024;

const HEADER: &str = "pigeon-node-status v1";
const KEY_UPDATED: &str = "updated_unix_secs";
const KEY_LISTEN: &str = "listen_addresses";
const KEY_STORE: &str = "store_writable";
const KEY_ADMISSION: &str = "admission";
const KEY_REGISTERED: &str = "registered_mailboxes";
const KEY_MAX_MAILBOXES: &str = "max_mailboxes";
const KEY_AUTHENTICATED: &str = "authenticated_peers";
const KEY_RELAY_BYTES: &str = "relay_bytes";
const KEY_FORWARDED_BYTES: &str = "forwarded_bytes";
const KEY_FORWARDING_REFUSED: &str = "forwarding_refused";

/// What the node reports about itself at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStatus {
    /// When the node wrote this status, in seconds since the Unix epoch.
    pub updated_unix_secs: u64,
    /// How many listen addresses are active right now.
    pub listen_addresses: u32,
    /// Whether the last write probe against the store succeeded.
    pub store_writable: bool,
    /// How the node admits new mailboxes (`--mailbox-admission`). A closed
    /// node still serves the mailboxes it has.
    pub admission: MailboxAdmissionMode,
    /// How many mailboxes are registered on this node right now.
    pub registered_mailboxes: u64,
    /// The most mailboxes the node keeps; `0` exactly when admission is closed.
    pub max_mailboxes: u64,
    /// How many distinct peers hold a connection whose handshake authenticated
    /// the `PeerId`, whose node proof verified and whose Identify signed peer
    /// record verified. The count holds no identity.
    pub authenticated_peers: u32,
    /// How many bytes went through circuits at the node since it started, as their relay or
    /// as one of their ends, in both directions.
    pub relay_bytes: u64,
    /// How many bytes the node passed on between two others since it started, in all its
    /// networks and in both directions (ADR 0040 section 2.11).
    pub forwarded_bytes: u64,
    /// How many requests to pass data on the node refused because `--member-forwarding`
    /// is off.
    pub forwarding_refused: u64,
}

/// Why a status text could not be read. Never quotes the text, which is
/// untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatusParseError {
    /// The first line is not the expected header (also: empty input).
    #[error("status header is missing or not `{HEADER}`")]
    BadHeader,
    /// A line is not `key=value` (also: a blank line).
    #[error("status line {line} is not `key=value`")]
    MalformedLine {
        /// One-based line number.
        line: usize,
    },
    /// A key this version does not know.
    #[error("status line {line} has an unknown key")]
    UnknownKey {
        /// One-based line number.
        line: usize,
    },
    /// A key appears twice.
    #[error("status line {line} repeats a key")]
    DuplicateKey {
        /// One-based line number.
        line: usize,
    },
    /// A value is not a canonical number or `true`/`false`.
    #[error("status line {line} has an invalid value")]
    InvalidValue {
        /// One-based line number.
        line: usize,
    },
    /// `admission` and `max_mailboxes` contradict each other (token and open
    /// need a quota above zero, closed needs zero).
    #[error("status admission and max_mailboxes contradict each other")]
    InconsistentAdmission,
    /// A required key is absent.
    #[error("status is missing the key `{key}`")]
    MissingKey {
        /// The absent key.
        key: &'static str,
    },
}

impl NodeStatus {
    /// The file content for this status.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "{HEADER}\n{KEY_UPDATED}={}\n{KEY_LISTEN}={}\n{KEY_STORE}={}\n\
             {KEY_ADMISSION}={}\n{KEY_REGISTERED}={}\n{KEY_MAX_MAILBOXES}={}\n\
             {KEY_AUTHENTICATED}={}\n{KEY_RELAY_BYTES}={}\n\
             {KEY_FORWARDED_BYTES}={}\n{KEY_FORWARDING_REFUSED}={}\n",
            self.updated_unix_secs,
            self.listen_addresses,
            self.store_writable,
            self.admission.word(),
            self.registered_mailboxes,
            self.max_mailboxes,
            self.authenticated_peers,
            self.relay_bytes,
            self.forwarded_bytes,
            self.forwarding_refused,
        )
    }

    /// One line for `pigeon-node health` and logs: admission and
    /// registered/max mailboxes. Holds counts only.
    #[must_use]
    pub fn admission_summary(&self) -> String {
        if self.admission.admits() {
            format!(
                "admission={} mailboxes={}/{}",
                self.admission.word(),
                self.registered_mailboxes,
                self.max_mailboxes
            )
        } else {
            format!("admission=closed mailboxes={}", self.registered_mailboxes)
        }
    }

    /// Reads a status back.
    ///
    /// # Errors
    /// [`StatusParseError`] for anything that [`NodeStatus::render`] would not
    /// have produced.
    pub fn parse(text: &str) -> Result<Self, StatusParseError> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(StatusParseError::BadHeader);
        }
        let mut updated = None;
        let mut listen = None;
        let mut store = None;
        let mut admission = None;
        let mut registered = None;
        let mut max_mailboxes = None;
        let mut authenticated = None;
        let mut relay_bytes = None;
        let mut forwarded_bytes = None;
        let mut forwarding_refused = None;
        for (index, text_line) in lines.enumerate() {
            let line = index + 2;
            let (key, value) = text_line
                .split_once('=')
                .ok_or(StatusParseError::MalformedLine { line })?;
            let invalid = StatusParseError::InvalidValue { line };
            let duplicate = StatusParseError::DuplicateKey { line };
            match key {
                KEY_UPDATED => set_once(&mut updated, parse_number(value), invalid, duplicate)?,
                KEY_LISTEN => set_once(&mut listen, parse_number(value), invalid, duplicate)?,
                KEY_STORE => set_once(&mut store, parse_flag(value), invalid, duplicate)?,
                KEY_ADMISSION => {
                    set_once(
                        &mut admission,
                        MailboxAdmissionMode::parse(value).ok(),
                        invalid,
                        duplicate,
                    )?;
                }
                KEY_REGISTERED => {
                    set_once(&mut registered, parse_number(value), invalid, duplicate)?;
                }
                KEY_MAX_MAILBOXES => {
                    set_once(&mut max_mailboxes, parse_number(value), invalid, duplicate)?;
                }
                KEY_AUTHENTICATED => {
                    set_once(&mut authenticated, parse_number(value), invalid, duplicate)?;
                }
                KEY_RELAY_BYTES => {
                    set_once(&mut relay_bytes, parse_number(value), invalid, duplicate)?;
                }
                KEY_FORWARDED_BYTES => {
                    set_once(
                        &mut forwarded_bytes,
                        parse_number(value),
                        invalid,
                        duplicate,
                    )?;
                }
                KEY_FORWARDING_REFUSED => {
                    set_once(
                        &mut forwarding_refused,
                        parse_number(value),
                        invalid,
                        duplicate,
                    )?;
                }
                _ => return Err(StatusParseError::UnknownKey { line }),
            }
        }
        let missing = |key| StatusParseError::MissingKey { key };
        let updated_unix_secs = updated.ok_or(missing(KEY_UPDATED))?;
        let listen_addresses = listen.ok_or(missing(KEY_LISTEN))?;
        let store_writable = store.ok_or(missing(KEY_STORE))?;
        let admission = admission.ok_or(missing(KEY_ADMISSION))?;
        let registered_mailboxes = registered.ok_or(missing(KEY_REGISTERED))?;
        let max_mailboxes: u64 = max_mailboxes.ok_or(missing(KEY_MAX_MAILBOXES))?;
        let authenticated_peers = authenticated.ok_or(missing(KEY_AUTHENTICATED))?;
        let relay_bytes = relay_bytes.ok_or(missing(KEY_RELAY_BYTES))?;
        let forwarded_bytes = forwarded_bytes.ok_or(missing(KEY_FORWARDED_BYTES))?;
        let forwarding_refused = forwarding_refused.ok_or(missing(KEY_FORWARDING_REFUSED))?;
        if admission.admits() != (max_mailboxes > 0) {
            return Err(StatusParseError::InconsistentAdmission);
        }
        Ok(Self {
            updated_unix_secs,
            listen_addresses,
            store_writable,
            admission,
            registered_mailboxes,
            max_mailboxes,
            authenticated_peers,
            relay_bytes,
            forwarded_bytes,
            forwarding_refused,
        })
    }
}

/// Stores `parsed` in `slot` unless the key was already seen or the value is
/// invalid.
fn set_once<T>(
    slot: &mut Option<T>,
    parsed: Option<T>,
    invalid: StatusParseError,
    duplicate: StatusParseError,
) -> Result<(), StatusParseError> {
    if slot.is_some() {
        return Err(duplicate);
    }
    *slot = Some(parsed.ok_or(invalid)?);
    Ok(())
}

/// Digits only and no leading zero (except `0` itself): one value, one
/// spelling.
fn parse_number<T: std::str::FromStr>(value: &str) -> Option<T> {
    let canonical = !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if canonical { value.parse().ok() } else { None }
}

fn parse_flag(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Seconds since the Unix epoch according to `clock`. A clock set before 1970
/// reads as 0, which makes every status look like it comes from the future, so
/// the node is reported unhealthy rather than healthy (fail closed).
#[must_use]
pub fn unix_now(clock: &dyn Clock) -> u64 {
    unix_secs(clock.now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pigeon_platform::clock::ManualClock;

    const GOOD: NodeStatus = NodeStatus {
        updated_unix_secs: 1_761_140_000,
        listen_addresses: 2,
        store_writable: true,
        admission: MailboxAdmissionMode::Open,
        registered_mailboxes: 3,
        max_mailboxes: 250,
        authenticated_peers: 2,
        relay_bytes: 4_096,
        forwarded_bytes: 8_192,
        forwarding_refused: 5,
    };

    #[test]
    fn unix_now_reads_the_injected_clock() {
        let clock = ManualClock::at_unix_secs(1_761_140_123);
        assert_eq!(unix_now(&clock), 1_761_140_123);
        clock.advance(std::time::Duration::from_secs(7));
        assert_eq!(unix_now(&clock), 1_761_140_130);
    }

    #[test]
    fn unix_now_of_a_clock_before_1970_is_zero() {
        let clock = ManualClock::at_unix_secs(1);
        clock.set_back(std::time::Duration::from_secs(5));
        assert_eq!(unix_now(&clock), 0);
    }

    fn parse_err(text: &str) -> StatusParseError {
        NodeStatus::parse(text).unwrap_err()
    }

    #[test]
    fn a_rendered_status_reads_back_unchanged() {
        assert_eq!(NodeStatus::parse(&GOOD.render()), Ok(GOOD));
        let down = NodeStatus {
            updated_unix_secs: 0,
            listen_addresses: 0,
            store_writable: false,
            admission: MailboxAdmissionMode::Closed,
            registered_mailboxes: 0,
            max_mailboxes: 0,
            authenticated_peers: 0,
            relay_bytes: 0,
            forwarded_bytes: 0,
            forwarding_refused: 0,
        };
        assert_eq!(NodeStatus::parse(&down.render()), Ok(down));
    }

    #[test]
    fn rendered_status_is_small_and_holds_no_free_text() {
        let widest = NodeStatus {
            updated_unix_secs: u64::MAX,
            listen_addresses: u32::MAX,
            store_writable: false,
            admission: MailboxAdmissionMode::Open,
            registered_mailboxes: u64::MAX,
            max_mailboxes: u64::MAX,
            authenticated_peers: u32::MAX,
            relay_bytes: u64::MAX,
            forwarded_bytes: u64::MAX,
            forwarding_refused: u64::MAX,
        };
        let text = widest.render();
        assert!(text.len() as u64 <= MAX_STATUS_BYTES / 2, "{}", text.len());
        assert!(text.is_ascii());
    }

    #[test]
    fn empty_or_foreign_text_has_a_bad_header() {
        assert_eq!(parse_err(""), StatusParseError::BadHeader);
        assert_eq!(parse_err("\n"), StatusParseError::BadHeader);
        assert_eq!(parse_err("hello\n"), StatusParseError::BadHeader);
        let other_version = GOOD.render().replace("v1", "v2");
        assert_eq!(parse_err(&other_version), StatusParseError::BadHeader);
    }

    #[test]
    fn a_missing_key_is_named() {
        let text = "pigeon-node-status v1\nupdated_unix_secs=1\nlisten_addresses=1\n";
        assert_eq!(
            parse_err(text),
            StatusParseError::MissingKey { key: KEY_STORE }
        );
        for key in [
            KEY_ADMISSION,
            KEY_REGISTERED,
            KEY_MAX_MAILBOXES,
            KEY_AUTHENTICATED,
        ] {
            let without = GOOD
                .render()
                .lines()
                .filter(|line| !line.starts_with(key))
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(parse_err(&without), StatusParseError::MissingKey { key });
        }
        assert_eq!(
            parse_err(HEADER),
            StatusParseError::MissingKey { key: KEY_UPDATED }
        );
    }

    #[test]
    fn unknown_duplicate_and_malformed_lines_are_rejected_with_their_line() {
        let body = GOOD.render();
        let line = body.lines().count() + 1;
        assert_eq!(
            parse_err(&format!("{body}extra=1\n")),
            StatusParseError::UnknownKey { line }
        );
        assert_eq!(
            parse_err(&format!("{body}listen_addresses=3\n")),
            StatusParseError::DuplicateKey { line }
        );
        assert_eq!(
            parse_err(&format!("{body}no equals sign\n")),
            StatusParseError::MalformedLine { line }
        );
        assert_eq!(
            parse_err(&format!("{body}\n")),
            StatusParseError::MalformedLine { line }
        );
    }

    #[test]
    fn values_must_be_canonical() {
        let with = |key: &str, value: &str| {
            let line = format!("{key}={value}");
            GOOD.render()
                .lines()
                .map(|existing| {
                    if existing.starts_with(key) {
                        line.clone()
                    } else {
                        existing.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        for value in [
            "",
            "-1",
            "+1",
            "01",
            "1 ",
            " 1",
            "1.0",
            "0x1",
            "99999999999999999999",
        ] {
            assert!(
                matches!(
                    NodeStatus::parse(&with(KEY_LISTEN, value)),
                    Err(StatusParseError::InvalidValue { line: 3 })
                ),
                "listen_addresses={value:?}"
            );
        }
        for value in ["", "TRUE", "True", "1", "yes", "true "] {
            assert!(
                matches!(
                    NodeStatus::parse(&with(KEY_STORE, value)),
                    Err(StatusParseError::InvalidValue { line: 4 })
                ),
                "store_writable={value:?}"
            );
        }
    }

    /// A status text with `lines` in the place of the line of the relayed bytes.
    fn with_relay_lines(lines: &str) -> String {
        GOOD.render()
            .split_inclusive('\n')
            .map(|line| {
                let is_replaced = line.starts_with("relay_bytes");
                if is_replaced { lines } else { line }
            })
            .collect()
    }

    #[test]
    fn the_status_has_the_relayed_bytes_exactly_once() {
        assert_eq!(GOOD.render(), with_relay_lines("relay_bytes=4096\n"));
        for bytes in [0, u64::MAX] {
            assert_eq!(
                NodeStatus::parse(&with_relay_lines(&format!("relay_bytes={bytes}\n"))),
                Ok(NodeStatus {
                    relay_bytes: bytes,
                    ..GOOD
                })
            );
        }
        assert_eq!(
            parse_err(&with_relay_lines("relay_bytes=1\nrelay_bytes=1\n")),
            StatusParseError::DuplicateKey { line: 10 }
        );
        assert_eq!(
            parse_err(&with_relay_lines("")),
            StatusParseError::MissingKey { key: "relay_bytes" }
        );
    }

    #[test]
    fn a_relayed_count_that_is_not_a_canonical_number_is_refused() {
        for value in ["", "01", "00", "+1", "-1", "18446744073709551616"] {
            assert_eq!(
                parse_err(&with_relay_lines(&format!("relay_bytes={value}\n"))),
                StatusParseError::InvalidValue { line: 9 },
                "{value:?}"
            );
        }
    }

    #[test]
    fn admission_must_be_closed_token_or_open_and_agree_with_the_quota() {
        let with = |from: &str, to: &str| GOOD.render().replace(from, to);
        for value in ["", "Open", "OPEN", "Token", "true", "1", "open ", "token "] {
            assert_eq!(
                parse_err(&with("admission=open", &format!("admission={value}"))),
                StatusParseError::InvalidValue { line: 5 },
                "admission={value:?}"
            );
        }
        // Open with a zero quota, and closed with a quota, are both refused.
        assert_eq!(
            parse_err(&with("max_mailboxes=250", "max_mailboxes=0")),
            StatusParseError::InconsistentAdmission
        );
        assert_eq!(
            parse_err(&with("admission=open", "admission=closed")),
            StatusParseError::InconsistentAdmission
        );
    }

    #[test]
    fn a_token_status_reads_back_and_its_summary_names_the_mode() {
        let token = NodeStatus {
            admission: MailboxAdmissionMode::Token,
            ..GOOD
        };
        assert_eq!(NodeStatus::parse(&token.render()), Ok(token));
        assert_eq!(token.admission_summary(), "admission=token mailboxes=3/250");
        assert_eq!(
            parse_err(
                &token
                    .render()
                    .replace("max_mailboxes=250", "max_mailboxes=0")
            ),
            StatusParseError::InconsistentAdmission
        );
    }

    #[test]
    fn the_summary_shows_admission_and_registered_over_max() {
        assert_eq!(GOOD.admission_summary(), "admission=open mailboxes=3/250");
        let closed = NodeStatus {
            admission: MailboxAdmissionMode::Closed,
            max_mailboxes: 0,
            ..GOOD
        };
        assert_eq!(closed.admission_summary(), "admission=closed mailboxes=3");
    }

    #[test]
    fn parse_errors_never_quote_the_input() {
        let text = "pigeon-node-status v1\nSECRETKEY=SECRETVALUE\n";
        let message = parse_err(text).to_string();
        assert!(!message.contains("SECRET"), "{message}");
    }
}
