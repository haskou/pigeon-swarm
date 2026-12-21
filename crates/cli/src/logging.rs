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
    use super::{capture::Capture, *};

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
        // The libraries warn once for every inbound stream they drop over a cap, before the
        // CLI sees it, so the filter is the only bound on those lines.
        for directives in [
            None,
            Some("trace"),
            Some("libp2p_request_response=trace"),
            Some("warn,libp2p_request_response::handler=warn"),
        ] {
            let output = logged(directives, || {
                tracing::warn!(
                    target: "libp2p_request_response::handler",
                    "Dropping inbound stream because we are at capacity"
                );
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
    fn the_cap_leaves_our_own_targets_alone() {
        let output = logged(Some("debug"), || {
            tracing::info!(target: "pigeon_sdk::messenger", "pigeon-info");
            tracing::debug!(target: "pigeon_sdk::messenger", "pigeon-debug");
        });
        assert!(output.contains("pigeon-info"), "{output}");
        assert!(output.contains("pigeon-debug"), "{output}");
    }

    #[test]
    fn an_unparsable_filter_falls_back_to_info() {
        let output = logged(Some("not a [filter"), || {
            tracing::info!(target: "pigeon_sdk::messenger", "pigeon-info");
            tracing::debug!(target: "pigeon_sdk::messenger", "pigeon-debug");
        });
        assert!(output.contains("pigeon-info"), "{output}");
        assert!(!output.contains("pigeon-debug"), "{output}");
    }
}
