// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the CLI.
//!
//! The user's `RUST_LOG` picks the levels, but the targets in [`LOG_CAPS`] are held at a
//! ceiling whatever it says: libsignal logs account id hex and prekey ids at `info`, and the
//! libp2p crates write a warning for every stream a peer opens over a cap. The caps are a
//! second filter that every event must also pass, so no `RUST_LOG` value (`trace`,
//! `libsignal=debug`) can raise them. The table is shared with the node
//! (`pigeon_platform::log_caps`); this module keeps the CLI's default level and its sink.

use pigeon_platform::log_caps::{LOG_CAPS, LogLevel};
use tracing::Subscriber;
use tracing_subscriber::{
    EnvFilter, Layer as _,
    filter::{FilterExt as _, LevelFilter, Targets},
    fmt::MakeWriter,
    layer::SubscriberExt as _,
};

#[cfg(test)]
pub mod capture;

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

#[cfg(test)]
mod tests {
    use pigeon_platform::log_caps::LogCap;
    use tracing::Level;

    use super::{capture::Capture, *};

    const LEVELS: [Level; 5] = [
        Level::TRACE,
        Level::DEBUG,
        Level::INFO,
        Level::WARN,
        Level::ERROR,
    ];

    /// The level of a cap's ceiling, read from its word and not through `level_filter`.
    fn ceiling_of(cap: &LogCap) -> Level {
        cap.ceiling.as_str().parse().unwrap()
    }

    /// Logs one event per level for `target` under `directives`; returns the output.
    #[expect(
        clippy::cognitive_complexity,
        reason = "test helper: six `tracing` macro calls with constant targets, whose expansions carry the score (score 44 against the limit 25)"
    )]
    fn logged(directives: Option<&str>, target_prefix: &str) -> String {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), directives), || {
            // Macros need a constant target, so each case names its own.
            if target_prefix == "libsignal" {
                tracing::info!(target: "libsignal_protocol::session", "libsignal-info");
                tracing::warn!(target: "libsignal_protocol::session", "libsignal-warn");
                tracing::info!(target: "signal_crypto::aes", "signal-crypto-info");
                tracing::trace!(target: "libsignal_core::address", "libsignal-trace");
            } else {
                tracing::info!(target: "pigeon_sdk::messenger", "pigeon-info");
                tracing::debug!(target: "pigeon_sdk::messenger", "pigeon-debug");
            }
        });
        capture.text()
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
    fn the_per_stream_warning_of_the_libp2p_crates_is_not_printed() {
        // The libraries warn once for every inbound stream they drop over a cap, before the
        // CLI sees it, so the filter is the only bound on those lines.
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), None), || {
            tracing::warn!(
                target: "libp2p_request_response::handler",
                "Dropping inbound stream because we are at capacity"
            );
            tracing::warn!(
                target: "libp2p_identify::handler",
                "Dropping inbound stream because we are at capacity"
            );
            tracing::error!(target: "libp2p_identify::handler", "identify-error");
        });
        let output = capture.text();
        assert!(!output.contains("Dropping inbound stream"), "{output}");
        assert!(output.contains("identify-error"), "{output}");
    }

    #[test]
    fn libsignal_info_is_dropped_and_warn_is_kept() {
        let output = logged(None, "libsignal");
        assert!(!output.contains("libsignal-info"), "{output}");
        assert!(!output.contains("signal-crypto-info"), "{output}");
        assert!(output.contains("libsignal-warn"), "{output}");
    }

    #[test]
    fn rust_log_cannot_raise_the_libsignal_cap() {
        for directives in ["trace", "libsignal_protocol=trace", "debug,libsignal=debug"] {
            let output = logged(Some(directives), "libsignal");
            assert!(!output.contains("libsignal-info"), "{directives}: {output}");
            assert!(
                !output.contains("libsignal-trace"),
                "{directives}: {output}"
            );
            assert!(
                !output.contains("signal-crypto-info"),
                "{directives}: {output}"
            );
            assert!(output.contains("libsignal-warn"), "{directives}: {output}");
        }
    }

    #[test]
    fn the_cap_leaves_our_own_targets_alone() {
        let output = logged(Some("debug"), "pigeon");
        assert!(output.contains("pigeon-info"), "{output}");
        assert!(output.contains("pigeon-debug"), "{output}");
    }

    #[test]
    fn an_unparsable_filter_falls_back_to_info() {
        let output = logged(Some("not a [filter"), "pigeon");
        assert!(output.contains("pigeon-info"), "{output}");
        assert!(!output.contains("pigeon-debug"), "{output}");
    }
}
