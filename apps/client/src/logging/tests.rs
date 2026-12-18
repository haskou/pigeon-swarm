// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed levels and the caps: one row per capped target, every level.

use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;

use super::{CAPS, subscriber};

/// A writer that keeps what is logged.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        let bytes = self.0.lock().expect("the capture lock").clone();
        String::from_utf8(bytes).expect("the formatter writes text")
    }
}

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the capture lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Capture {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

/// Logs one event at each of the five levels for each target, with the message
/// `<target>@<level>`, and gives the targets. A target of an event is a
/// constant, so each one is written out.
macro_rules! every_level {
    ($($target:literal),+ $(,)?) => {{
        $(
            tracing::error!(target: $target, concat!($target, "@error"));
            tracing::warn!(target: $target, concat!($target, "@warn"));
            tracing::info!(target: $target, concat!($target, "@info"));
            tracing::debug!(target: $target, concat!($target, "@debug"));
            tracing::trace!(target: $target, concat!($target, "@trace"));
        )+
        [$($target),+]
    }};
}

const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// The levels of `target` that reached `output`.
fn kept(output: &str, target: &str) -> Vec<&'static str> {
    LEVELS
        .into_iter()
        .filter(|level| output.contains(&format!("{target}@{level}")))
        .collect()
}

/// Runs `emit` under the subscriber of the client and gives what it wrote.
fn logged<const N: usize>(emit: fn() -> [&'static str; N]) -> (Vec<&'static str>, String) {
    let capture = Capture::default();
    let targets = tracing::subscriber::with_default(subscriber(capture.clone()), emit);
    (targets.to_vec(), capture.text())
}

#[expect(
    clippy::cognitive_complexity,
    reason = "five `tracing` macro calls for each of fourteen constant targets; the expansions carry the score"
)]
fn emit_window_targets() -> [&'static str; 14] {
    every_level!(
        "dioxus",
        "dioxus_core",
        "dioxus_core_types",
        "dioxus_desktop",
        "dioxus_document",
        "dioxus_history",
        "dioxus_hooks",
        "dioxus_html",
        "dioxus_interpreter_js",
        "dioxus_signals",
        "dioxus_stores",
        "dioxus_cli_config",
        "wry",
        "tao",
    )
}

#[expect(
    clippy::cognitive_complexity,
    reason = "five `tracing` macro calls for each constant target; the expansions carry the score"
)]
fn emit_signal_targets() -> [&'static str; 2] {
    every_level!("libsignal", "signal_crypto")
}

#[expect(
    clippy::cognitive_complexity,
    reason = "five `tracing` macro calls for each constant target; the expansions carry the score"
)]
fn emit_stream_targets() -> [&'static str; 2] {
    every_level!("libp2p_request_response", "libp2p_identify")
}

#[expect(
    clippy::cognitive_complexity,
    reason = "five `tracing` macro calls for each constant target; the expansions carry the score"
)]
fn emit_own_and_other_targets() -> [&'static str; 4] {
    every_level!(
        "pigeon_client",
        "pigeon_client::backend::chat",
        "some_library::module",
        "an_unlisted_crate"
    )
}

#[test]
fn the_window_and_page_runtime_targets_keep_errors_and_warnings_only() {
    let (targets, output) = logged(emit_window_targets);
    for target in targets {
        assert_eq!(kept(&output, target), ["error", "warn"], "{target}");
    }
}

#[test]
fn the_libsignal_targets_keep_errors_and_warnings_only() {
    let (targets, output) = logged(emit_signal_targets);
    for target in targets {
        assert_eq!(kept(&output, target), ["error", "warn"], "{target}");
    }
}

#[test]
fn the_stream_warning_targets_keep_errors_only() {
    let (targets, output) = logged(emit_stream_targets);
    for target in targets {
        assert_eq!(kept(&output, target), ["error"], "{target}");
    }
}

#[test]
fn the_tests_cover_every_target_of_the_cap_table_and_no_other() {
    let ceilings = [
        (
            emit_window_targets().to_vec(),
            tracing_subscriber::filter::LevelFilter::WARN,
        ),
        (
            emit_signal_targets().to_vec(),
            tracing_subscriber::filter::LevelFilter::WARN,
        ),
        (
            emit_stream_targets().to_vec(),
            tracing_subscriber::filter::LevelFilter::ERROR,
        ),
    ];
    assert_eq!(CAPS.len(), ceilings.len());
    for (cap, (emitted, ceiling)) in CAPS.iter().zip(ceilings) {
        assert_eq!(cap.targets, emitted.as_slice());
        assert_eq!(cap.ceiling, ceiling);
        assert_ne!(cap.reason, "");
    }
}

#[test]
fn the_client_logs_its_own_events_from_info_up() {
    let (_, output) = logged(emit_own_and_other_targets);
    for target in ["pigeon_client", "pigeon_client::backend::chat"] {
        assert_eq!(kept(&output, target), ["error", "warn", "info"], "{target}");
    }
}

#[test]
fn a_library_that_is_on_no_list_logs_from_warn_up() {
    let (_, output) = logged(emit_own_and_other_targets);
    for target in ["some_library::module", "an_unlisted_crate"] {
        assert_eq!(kept(&output, target), ["error", "warn"], "{target}");
    }
}
