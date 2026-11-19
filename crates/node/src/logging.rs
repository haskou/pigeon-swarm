// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the node.
//!
//! The operator's `RUST_LOG` picks the levels, but the targets in
//! [`CAPPED_TARGETS`] are held at a ceiling whatever it says (`trace`,
//! `quinn_proto=trace`): the audit in `docs/security-logging.md` found that
//! the `trace` events of one can carry bearer tokens and that two others write
//! a warning for every stream a peer opens over a cap. The caps
//! are a second filter every event must also pass, so no `RUST_LOG` value can
//! raise them (the same design as `crates/cli/src/logging.rs`, PS-016).
//!
//! The `log` crate is deliberately not bridged into `tracing` (M0 choice, not
//! a necessity). `yamux` logs through `log` and its `trace!` calls print whole
//! frame bodies. A bridge plus a name-based cap (`yamux` at `DEBUG`) would
//! work, because `tracing-log` filters a record under its real target; the
//! node simply has no use for those records yet, so with no bridge they go
//! nowhere, at any `RUST_LOG`.

use tracing::Subscriber;
use tracing_subscriber::{
    EnvFilter, Layer as _,
    filter::{FilterExt as _, LevelFilter, Targets},
    fmt::MakeWriter,
    layer::SubscriberExt as _,
};

/// Used when `RUST_LOG` is unset or unparsable.
const DEFAULT_DIRECTIVES: &str = "info";

/// A target prefix and the most verbose level its events may reach.
pub struct Cap {
    /// Module-path prefix of the dependency (`quinn_proto` also covers
    /// `quinn_proto::connection`).
    pub target: &'static str,
    /// The ceiling, whatever `RUST_LOG` asks for.
    pub ceiling: LevelFilter,
    /// Why, with the call site found by the audit.
    pub reason: &'static str,
}

/// The dependencies capped by the audit (`docs/security-logging.md`).
///
/// `rustls` is not here: its log macros are compiled out in this build (its
/// `logging` feature is off) and it logs through `log`, not `tracing`.
pub const CAPPED_TARGETS: [Cap; 3] = [
    Cap {
        target: "quinn_proto",
        ceiling: LevelFilter::DEBUG,
        reason: "`trace!(\"got frame {:?}\")` in connection/mod.rs prints NEW_TOKEN \
                 address-validation tokens and NEW_CONNECTION_ID stateless-reset tokens",
    },
    Cap {
        target: "libp2p_request_response",
        ceiling: LevelFilter::ERROR,
        reason: "`warn!(\"Dropping inbound stream because we are at capacity\")` in \
                 handler.rs fires once for every stream a peer opens over the stream cap, \
                 before the node is told of the request, so the node cannot count it and a \
                 peer could write a line per stream; the cap hides the other warnings of \
                 this crate too",
    },
    Cap {
        target: "libp2p_identify",
        ceiling: LevelFilter::ERROR,
        reason: "`warn!(\"Dropping inbound stream because we are at capacity\")` in \
                 handler.rs fires once for every identify stream a peer opens over the 10 \
                 the library accepts per connection, before the node is told, so the node \
                 cannot count it and a peer could write a line per stream; the cap hides \
                 the other warnings and the `trace` of the peer's `Info` of this crate too",
    },
];

/// A subscriber that writes formatted events to `writer`, filtered by
/// `directives` (the `RUST_LOG` syntax) and by [`CAPPED_TARGETS`].
pub fn subscriber<W>(writer: W, directives: Option<&str>) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let requested = directives
        .and_then(|text| EnvFilter::try_new(text).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_DIRECTIVES));
    let cap = CAPPED_TARGETS.iter().fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |cap, entry| cap.with_target(entry.target, entry.ceiling),
    );
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(requested.and(cap));
    tracing_subscriber::registry().with(layer)
}

/// A writer that collects what is logged, for the tests that read a node's log.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    /// A writer that collects what is logged.
    #[derive(Clone, Default)]
    pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Capture {
        /// Everything written so far, as text.
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'w> MakeWriter<'w> for Capture {
        type Writer = Self;

        fn make_writer(&'w self) -> Self::Writer {
            self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing::Level;

    use super::{test_support::Capture, *};

    /// Runs `emit` under a subscriber built from `directives`; returns the output.
    fn logged(directives: Option<&str>, emit: impl FnOnce()) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), directives), emit);
        capture.text()
    }

    /// One event per level at a capped target; the message names the target and
    /// the level (`name-level`).
    macro_rules! emit_every_level {
        ($target:literal, $name:literal) => {
            tracing::trace!(target: $target, "{}-trace", $name);
            tracing::debug!(target: $target, "{}-debug", $name);
            tracing::info!(target: $target, "{}-info", $name);
            tracing::warn!(target: $target, "{}-warn", $name);
            tracing::error!(target: $target, "{}-error", $name);
        };
    }

    /// One event per level at every capped target. Macros need constant
    /// targets, so the list is written out; `every_capped_target_is_emitted`
    /// keeps it in step with [`CAPPED_TARGETS`].
    #[expect(
        clippy::cognitive_complexity,
        reason = "test helper: three `emit_every_level!` calls whose `tracing` macro expansions carry the score; the targets must be written out (106/25 at the PS-1378 adoption)"
    )]
    fn emit_all_capped() {
        emit_every_level!("quinn_proto::connection", "quinn_proto");
        emit_every_level!(
            "libp2p_request_response::handler",
            "libp2p_request_response"
        );
        emit_every_level!("libp2p_identify::handler", "libp2p_identify");
    }

    /// Names that [`emit_all_capped`] emits for, in the order of [`CAPPED_TARGETS`].
    const EMITTED: [&str; 3] = ["quinn_proto", "libp2p_request_response", "libp2p_identify"];

    const LEVELS: [Level; 5] = [
        Level::TRACE,
        Level::DEBUG,
        Level::INFO,
        Level::WARN,
        Level::ERROR,
    ];

    const RAISING_DIRECTIVES: [&str; 8] = [
        "trace",
        "debug",
        "quinn_proto=trace",
        "info,quinn_proto::connection=trace",
        "libp2p_request_response=trace",
        "warn,libp2p_request_response::handler=warn",
        "libp2p_identify=trace",
        "warn,libp2p_identify::handler=warn",
    ];

    /// Whether the event [`emit_all_capped`] wrote at `level` for `name` is in
    /// `output`.
    fn printed(output: &str, name: &str, level: Level) -> bool {
        output.contains(&format!("{name}-{}", level.as_str().to_lowercase()))
    }

    #[test]
    fn every_capped_target_is_emitted() {
        let capped: Vec<&str> = CAPPED_TARGETS.iter().map(|entry| entry.target).collect();
        assert_eq!(
            capped, EMITTED,
            "update `emit_all_capped` with the cap list"
        );
    }

    #[test]
    fn rust_log_cannot_raise_a_cap() {
        for directives in RAISING_DIRECTIVES {
            let output = logged(Some(directives), emit_all_capped);
            for (entry, name) in CAPPED_TARGETS.iter().zip(EMITTED) {
                for level in LEVELS.into_iter().filter(|level| *level > entry.ceiling) {
                    assert!(
                        !printed(&output, name, level),
                        "{directives}: {name} printed {level}: {output}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_capped_target_keeps_the_levels_up_to_its_ceiling() {
        let output = logged(Some("trace"), emit_all_capped);
        for (entry, name) in CAPPED_TARGETS.iter().zip(EMITTED) {
            for level in LEVELS.into_iter().filter(|level| *level <= entry.ceiling) {
                assert!(printed(&output, name, level), "{name} {level}: {output}");
            }
        }
    }

    #[test]
    fn the_default_level_still_applies_below_a_ceiling() {
        let output = logged(None, emit_all_capped);
        for (entry, name) in CAPPED_TARGETS.iter().zip(EMITTED) {
            for level in LEVELS {
                let expected = level <= entry.ceiling && level <= Level::INFO;
                assert_eq!(
                    printed(&output, name, level),
                    expected,
                    "{name} {level}: {output}"
                );
            }
        }
    }

    #[test]
    fn the_library_warning_for_a_stream_over_the_cap_is_not_printed_at_the_default_filter() {
        // `libp2p-request-response` warns once for every inbound stream it
        // drops at capacity, before the node sees the request, so the node
        // cannot aggregate it: the filter is the only bound on those lines.
        let output = logged(None, || {
            for _ in 0..1000 {
                tracing::warn!(
                    target: "libp2p_request_response::handler",
                    "Dropping inbound stream because we are at capacity"
                );
            }
            tracing::error!(target: "libp2p_request_response::handler", "library-error");
        });
        assert!(!output.contains("Dropping inbound stream"), "{output}");
        assert!(output.contains("library-error"), "{output}");
    }

    #[test]
    fn the_identify_warning_for_a_stream_over_the_cap_is_not_printed_at_the_default_filter() {
        // `libp2p-identify` warns once for every inbound identify stream it
        // drops over its 10 per connection, before the node sees it: the
        // filter is the only bound on those lines (`docs/security-logging.md`).
        let output = logged(None, || {
            for _ in 0..1000 {
                tracing::warn!(
                    target: "libp2p_identify::handler",
                    "Dropping inbound stream because we are at capacity"
                );
            }
            tracing::error!(target: "libp2p_identify::handler", "identify-error");
        });
        assert!(!output.contains("Dropping inbound stream"), "{output}");
        assert!(output.contains("identify-error"), "{output}");
    }

    #[test]
    fn the_caps_leave_our_own_and_other_targets_alone() {
        let output = logged(Some("trace"), || {
            tracing::trace!(target: "pigeon_node::node", "own-trace");
            tracing::trace!(target: "libp2p_swarm", "swarm-trace");
            tracing::trace!(target: "quinn_proto_lookalike", "prefix-trace");
        });
        assert!(output.contains("own-trace"), "{output}");
        assert!(output.contains("swarm-trace"), "{output}");
        // A cap is a name prefix, so a crate that merely starts with the same
        // letters is capped too: stricter, never looser.
        assert!(!output.contains("prefix-trace"), "{output}");
    }

    #[test]
    fn an_unparsable_filter_falls_back_to_info() {
        let output = logged(Some("not a [filter"), || {
            tracing::info!(target: "pigeon_node::node", "own-info");
            tracing::debug!(target: "pigeon_node::node", "own-debug");
        });
        assert!(output.contains("own-info"), "{output}");
        assert!(!output.contains("own-debug"), "{output}");
    }
}
