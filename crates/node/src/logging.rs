// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the node.
//!
//! The operator's `RUST_LOG` picks the levels, but the targets in
//! [`CAPPED_TARGETS`] are held at a ceiling whatever it says (`trace`,
//! `quinn_proto=trace`): the audit in `docs/security-logging.md` found that
//! their `trace` events can carry bearer tokens. The caps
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
pub const CAPPED_TARGETS: [Cap; 1] = [Cap {
    target: "quinn_proto",
    ceiling: LevelFilter::DEBUG,
    reason: "`trace!(\"got frame {:?}\")` in connection/mod.rs prints NEW_TOKEN \
             address-validation tokens and NEW_CONNECTION_ID stateless-reset tokens",
}];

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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A writer that collects what is logged.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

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

    /// Runs `emit` under a subscriber built from `directives`; returns the output.
    fn logged(directives: Option<&str>, emit: impl FnOnce()) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), directives), emit);
        String::from_utf8(capture.0.lock().unwrap().clone()).unwrap()
    }

    /// One event per level at every capped target. Macros need constant
    /// targets, so the list is written out; `every_capped_target_is_emitted`
    /// keeps it in step with [`CAPPED_TARGETS`].
    fn emit_all_capped() {
        tracing::trace!(target: "quinn_proto::connection", "quinn_proto-trace");
        tracing::debug!(target: "quinn_proto::connection", "quinn_proto-debug");
        tracing::info!(target: "quinn_proto::connection", "quinn_proto-info");
    }

    /// Names (`quinn_proto`) that [`emit_all_capped`] emits for.
    const EMITTED: [&str; 1] = ["quinn_proto"];

    const RAISING_DIRECTIVES: [&str; 4] = [
        "trace",
        "debug",
        "quinn_proto=trace",
        "info,quinn_proto::connection=trace",
    ];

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
            for name in EMITTED {
                assert!(
                    !output.contains(&format!("{name}-trace")),
                    "{directives}: {output}"
                );
            }
        }
    }

    #[test]
    fn a_capped_target_keeps_the_levels_up_to_its_ceiling() {
        let output = logged(Some("trace"), emit_all_capped);
        for name in EMITTED {
            assert!(output.contains(&format!("{name}-debug")), "{output}");
            assert!(output.contains(&format!("{name}-info")), "{output}");
        }
    }

    #[test]
    fn the_default_level_still_applies_below_a_ceiling() {
        let output = logged(None, emit_all_capped);
        for name in EMITTED {
            assert!(output.contains(&format!("{name}-info")), "{output}");
            assert!(!output.contains(&format!("{name}-debug")), "{output}");
        }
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
