// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the node. The operator's `RUST_LOG` picks the levels, but the
//! targets in [`LOG_CAPS`] are held at a ceiling whatever it says: the audit in
//! `docs/security/logging.md` found that the `trace` events of one can carry bearer
//! tokens and that three others write a warning for every stream a peer opens over a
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
    use super::{test_support::Capture, *};

    /// Runs `emit` under a subscriber built from `directives`; returns the output.
    fn logged(directives: Option<&str>, emit: impl FnOnce()) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), directives), emit);
        capture.text()
    }

    /// The wiring of the shared table, through one planted row: the ceiling of
    /// `libp2p_request_response` is `error`, so its warning is dropped at the default
    /// filter and under every `RUST_LOG` that asks for more, and its error is kept.
    /// The rows themselves are tested in `pigeon_platform::log_caps`.
    #[test]
    fn a_capped_target_stays_at_its_ceiling_whatever_rust_log_says() {
        // `libp2p-request-response` warns once for every inbound stream it drops at
        // capacity, before the node sees the request, so the node cannot aggregate it:
        // the filter is the only bound on those lines.
        for directives in [
            None,
            Some("trace"),
            Some("libp2p_request_response=trace"),
            Some("warn,libp2p_request_response::handler=warn"),
        ] {
            let output = logged(directives, || {
                for _ in 0..1000 {
                    tracing::warn!(
                        target: "libp2p_request_response::handler",
                        "Dropping inbound stream because we are at capacity"
                    );
                }
                tracing::error!(target: "libp2p_request_response::handler", "library-error");
            });
            assert!(
                !output.contains("Dropping inbound stream"),
                "{directives:?}: {output}"
            );
            assert!(output.contains("library-error"), "{directives:?}: {output}");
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
