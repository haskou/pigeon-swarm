// SPDX-License-Identifier: AGPL-3.0-only
//! The log cap table of the node and the CLI: the targets whose events stay below a ceiling
//! whatever `RUST_LOG` says, and why (`docs/security/logging.md`).
//!
//! The table is plain data: this crate has no logging dependency, so each binary turns the rows
//! into a second filter that every event must also pass, beside the filter its operator picks.
//! Both binaries read this one table, so a cap added for one cannot be missing from the other.

/// The most verbose level a capped target may reach, in the words `RUST_LOG` uses.
///
/// The variants do not carry the bare names `Debug` and `Error`: a public type of either name
/// makes `rustc` print the full path of the standard trait in its diagnostics, and the
/// compile-fail expectations of this crate record the short one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    /// Only errors.
    UpToError,
    /// Errors and warnings.
    UpToWarn,
    /// Up to informational events.
    UpToInfo,
    /// Up to debugging events.
    UpToDebug,
    /// Every event.
    UpToTrace,
}

impl LogLevel {
    /// The lowercase word of the level (`warn`), which a level filter parses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpToError => "error",
            Self::UpToWarn => "warn",
            Self::UpToInfo => "info",
            Self::UpToDebug => "debug",
            Self::UpToTrace => "trace",
        }
    }
}

/// A target prefix and the most verbose level its events may reach.
#[derive(Clone, Copy, Debug)]
pub struct LogCap {
    /// Module-path prefix of the dependency (`quinn_proto` also covers
    /// `quinn_proto::connection`).
    pub target: &'static str,
    /// The ceiling, whatever `RUST_LOG` asks for.
    pub ceiling: LogLevel,
    /// Why, with the call site found by the audit.
    pub reason: &'static str,
}

/// The dependencies capped by the audit (`docs/security/logging.md`), for every binary.
///
/// `rustls` is not here: its log macros are compiled out in this build (its `logging` feature
/// is off) and it logs through `log`, not `tracing`.
pub const LOG_CAPS: [LogCap; 8] = [
    LogCap {
        target: "libsignal",
        ceiling: LogLevel::UpToWarn,
        reason: "libsignal's crates (`libsignal_protocol`, `libsignal_core`, ...) log account id \
                 hex and prekey ids at `info`",
    },
    LogCap {
        target: "signal_crypto",
        ceiling: LogLevel::UpToWarn,
        reason: "`signal-crypto`, which libsignal pulls in, is held at the same ceiling as \
                 libsignal",
    },
    LogCap {
        target: "quinn_proto",
        ceiling: LogLevel::UpToDebug,
        reason: "`trace!(\"got frame {:?}\")` in connection/mod.rs prints NEW_TOKEN \
                 address-validation tokens and NEW_CONNECTION_ID stateless-reset tokens",
    },
    LogCap {
        target: "quinn_udp",
        ceiling: LogLevel::UpToError,
        reason: "`warn!(\"sendmsg error: ...\")` in lib.rs prints the destination of a send that \
                 failed, an address that a node name resolved to, at the default level of every \
                 binary; the cap hides the other warnings of this crate too",
    },
    LogCap {
        target: "libp2p_request_response",
        ceiling: LogLevel::UpToError,
        reason: "`warn!(\"Dropping inbound stream because we are at capacity\")` in handler.rs \
                 fires once for every stream a peer opens over the stream cap, before the node \
                 is told of the request, so the node cannot count it and a peer could write a \
                 line per stream; the cap hides the other warnings of this crate too",
    },
    LogCap {
        target: "libp2p_identify",
        ceiling: LogLevel::UpToError,
        reason: "`warn!(\"Dropping inbound stream because we are at capacity\")` in handler.rs \
                 fires once for every identify stream a peer opens over the 10 the library \
                 accepts per connection, before the node is told, so the node cannot count it \
                 and a peer could write a line per stream; the cap hides the other warnings and \
                 the `trace` of the peer's `Info` of this crate too",
    },
    LogCap {
        target: "libp2p_relay",
        ceiling: LogLevel::UpToError,
        reason: "`warn!(\"Dropping inbound stream because we are at capacity\")` in \
                 behaviour/handler.rs and priv_client/handler.rs fires once for every relay \
                 stream a peer opens over the 10 the library accepts per connection, before the \
                 node is told, so the node cannot count it and a peer could write a line per \
                 stream; the cap hides the other warnings of this crate too",
    },
    LogCap {
        target: "libp2p_dcutr",
        ceiling: LogLevel::UpToError,
        reason: "`warn!(\"New inbound connect stream while still upgrading previous one\")` in \
                 handler/relayed.rs fires once for every exchange a peer opens beside a running \
                 one, before the node is told; the cap also hides the `debug` that prints the \
                 addresses a peer named",
    },
];

#[cfg(test)]
mod tests {
    use super::{LOG_CAPS, LogLevel};

    const WORDS: [(LogLevel, &str); 5] = [
        (LogLevel::UpToError, "error"),
        (LogLevel::UpToWarn, "warn"),
        (LogLevel::UpToInfo, "info"),
        (LogLevel::UpToDebug, "debug"),
        (LogLevel::UpToTrace, "trace"),
    ];

    #[test]
    fn the_table_is_the_union_of_the_rows_of_the_node_and_the_cli() {
        let rows: Vec<(&str, LogLevel)> = LOG_CAPS
            .iter()
            .map(|cap| (cap.target, cap.ceiling))
            .collect();
        assert_eq!(
            rows,
            [
                ("libsignal", LogLevel::UpToWarn),
                ("signal_crypto", LogLevel::UpToWarn),
                ("quinn_proto", LogLevel::UpToDebug),
                ("quinn_udp", LogLevel::UpToError),
                ("libp2p_request_response", LogLevel::UpToError),
                ("libp2p_identify", LogLevel::UpToError),
                ("libp2p_relay", LogLevel::UpToError),
                ("libp2p_dcutr", LogLevel::UpToError),
            ]
        );
    }

    #[test]
    fn every_row_gives_its_reason() {
        for cap in LOG_CAPS {
            assert!(
                cap.reason.len() > 40,
                "{}: the reason is missing or a stub",
                cap.target
            );
        }
    }

    #[test]
    fn no_target_covers_another_so_no_event_meets_two_ceilings() {
        for (index, cap) in LOG_CAPS.iter().enumerate() {
            for (other_index, other) in LOG_CAPS.iter().enumerate() {
                assert!(
                    index == other_index || !other.target.starts_with(cap.target),
                    "{} covers {}",
                    cap.target,
                    other.target
                );
            }
        }
    }

    #[test]
    fn a_level_prints_as_its_lowercase_word() {
        for (level, word) in WORDS {
            assert_eq!(level.as_str(), word);
        }
    }
}
