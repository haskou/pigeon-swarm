// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the CLI.
//!
//! The user's `RUST_LOG` picks the levels, but libsignal's targets are capped
//! at `warn` whatever it says: libsignal logs account id hex and prekey ids at
//! `info` (PS-016 criterion 5). The cap is a second filter that every event
//! must also pass, so no `RUST_LOG` value (`trace`, `libsignal=debug`) can
//! raise it.

use tracing::Subscriber;
use tracing_subscriber::{
    EnvFilter, Layer as _,
    filter::{FilterExt as _, LevelFilter, Targets},
    fmt::MakeWriter,
    layer::SubscriberExt as _,
};

/// Used when `RUST_LOG` is unset or unparsable.
const DEFAULT_DIRECTIVES: &str = "info";

/// Target prefixes of libsignal's crates (`libsignal_protocol`,
/// `libsignal_core`, ...) and of `signal-crypto`, which it pulls in.
const LIBSIGNAL_TARGETS: [&str; 2] = ["libsignal", "signal_crypto"];

/// The most verbose level libsignal events may reach.
const LIBSIGNAL_CAP: LevelFilter = LevelFilter::WARN;

/// A subscriber that writes formatted events to `writer`, filtered by
/// `directives` (the `RUST_LOG` syntax) and by the libsignal cap.
pub fn subscriber<W>(writer: W, directives: Option<&str>) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let requested = directives
        .and_then(|text| EnvFilter::try_new(text).ok())
        .unwrap_or_else(|| EnvFilter::new(DEFAULT_DIRECTIVES));
    let cap = LIBSIGNAL_TARGETS.iter().fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |cap, target| cap.with_target(*target, LIBSIGNAL_CAP),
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

    /// Logs one event per level for `target` under `directives`; returns the output.
    #[expect(
        clippy::cognitive_complexity,
        reason = "test helper: six `tracing` macro calls with constant targets, whose expansions carry the score (44/25 at the PS-1378 adoption)"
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
        let bytes = capture.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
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
