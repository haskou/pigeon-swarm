// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the node. The operator's `RUST_LOG` picks the levels, but the
//! targets in [`LOG_CAPS`] are held at a ceiling whatever it says: the audit in
//! `docs/security/logging.md` found that the `trace` events of one can carry bearer
//! tokens and that two others write a warning for every stream a peer opens over a
//! cap. The caps are a second filter every event must also pass, so no `RUST_LOG`
//! value can raise them. The table is shared with the CLI
//! (`pigeon_platform::log_caps`); this module keeps the node's default level and its
//! sink.
//!
//! The `log` crate is deliberately not bridged into `tracing`: `yamux` logs through
//! `log` and its `trace!` calls print whole frame bodies. With no bridge those records
//! go nowhere, at any `RUST_LOG`.

use pigeon_platform::log_caps::{LOG_CAPS, LogLevel};
use tracing::Subscriber;
use tracing_subscriber::{
    EnvFilter, Layer as _,
    filter::{FilterExt as _, LevelFilter, Targets},
    fmt::MakeWriter,
    layer::SubscriberExt as _,
};

/// Used when `RUST_LOG` is unset or unparsable.
const DEFAULT_DIRECTIVES: &str = "info";

/// The filter that holds every target of [`LOG_CAPS`] at its ceiling and lets the rest through.
fn caps() -> Targets {
    LOG_CAPS.iter().fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |caps, cap| caps.with_target(cap.target, level_filter(cap.ceiling)),
    )
}

/// The filter of one ceiling. A word the filter cannot read turns the target off: a cap
/// is stricter, never looser.
fn level_filter(ceiling: LogLevel) -> LevelFilter {
    ceiling.as_str().parse().unwrap_or(LevelFilter::OFF)
}

/// A subscriber that writes formatted events to `writer`, filtered by
/// `directives` (the `RUST_LOG` syntax) and by [`LOG_CAPS`].
pub fn subscriber<W>(writer: W, directives: Option<&str>) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let requested = directives
        .and_then(|text| EnvFilter::try_new(text).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_DIRECTIVES));
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(requested.and(caps()));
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
    use pigeon_platform::log_caps::LogCap;
    use tracing::Level;

    use super::{test_support::Capture, *};

    /// The level of a cap's ceiling, read from its word and not through `level_filter`.
    fn ceiling_of(cap: &LogCap) -> Level {
        cap.ceiling.as_str().parse().unwrap()
    }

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
    /// keeps it in step with [`LOG_CAPS`].
    #[expect(
        clippy::cognitive_complexity,
        reason = "test helper: one `emit_every_level!` call per capped target, whose `tracing` macro expansions carry the score; the targets must be written out"
    )]
    fn emit_all_capped() {
        emit_every_level!("libsignal_protocol::session", "libsignal");
        emit_every_level!("signal_crypto::aes", "signal_crypto");
        emit_every_level!("quinn_proto::connection", "quinn_proto");
        emit_every_level!(
            "libp2p_request_response::handler",
            "libp2p_request_response"
        );
        emit_every_level!("libp2p_identify::handler", "libp2p_identify");
    }

    /// Names that [`emit_all_capped`] emits for, in the order of [`LOG_CAPS`].
    const EMITTED: [&str; 5] = [
        "libsignal",
        "signal_crypto",
        "quinn_proto",
        "libp2p_request_response",
        "libp2p_identify",
    ];

    const LEVELS: [Level; 5] = [
        Level::TRACE,
        Level::DEBUG,
        Level::INFO,
        Level::WARN,
        Level::ERROR,
    ];

    const RAISING_DIRECTIVES: [&str; 10] = [
        "trace",
        "debug",
        "libsignal_protocol=trace",
        "signal_crypto=trace",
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
        let capped: Vec<&str> = LOG_CAPS.iter().map(|entry| entry.target).collect();
        assert_eq!(
            capped, EMITTED,
            "update `emit_all_capped` with the cap list"
        );
    }

    #[test]
    fn the_filter_applies_every_row_of_the_shared_table() {
        let filter = caps();
        for cap in LOG_CAPS {
            // A module below the capped prefix, as the dependency logs it.
            let target = format!("{}::inner", cap.target);
            for level in LEVELS {
                assert_eq!(
                    filter.would_enable(&target, &level),
                    level <= ceiling_of(&cap),
                    "{target} at {level}"
                );
            }
        }
    }

    #[test]
    fn rust_log_cannot_raise_a_cap() {
        for directives in RAISING_DIRECTIVES {
            let output = logged(Some(directives), emit_all_capped);
            for (entry, name) in LOG_CAPS.iter().zip(EMITTED) {
                for level in LEVELS
                    .into_iter()
                    .filter(|level| *level > ceiling_of(entry))
                {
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
        for (entry, name) in LOG_CAPS.iter().zip(EMITTED) {
            for level in LEVELS
                .into_iter()
                .filter(|level| *level <= ceiling_of(entry))
            {
                assert!(printed(&output, name, level), "{name} {level}: {output}");
            }
        }
    }

    #[test]
    fn the_default_level_still_applies_below_a_ceiling() {
        let output = logged(None, emit_all_capped);
        for (entry, name) in LOG_CAPS.iter().zip(EMITTED) {
            for level in LEVELS {
                let expected = level <= ceiling_of(entry) && level <= Level::INFO;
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
        // filter is the only bound on those lines (`docs/security/logging.md`).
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
