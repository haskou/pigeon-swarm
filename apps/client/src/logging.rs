// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the client: stderr only, at levels no setting changes.
//!
//! The client reads no `RUST_LOG`: a desktop app has no console, and a person
//! never has to widen what it writes. Every target that is not the client's
//! own logs from `warn` up. A second filter, `caps`, holds the targets of
//! the table the node and the CLI share (`pigeon_platform::log_caps`) and the
//! targets of the window library at a ceiling, and every event must pass both,
//! so no change of the first filter can raise the second (the same design as
//! `crates/cli/src/logging.rs` and `crates/node/src/logging.rs`). The `log`
//! crate is not bridged into `tracing`, and nothing is written to a file or to
//! the system log (`docs/security/desktop-client.md` rules 32 and 33).

use pigeon_platform::log_caps::{LOG_CAPS, LogLevel};
use tracing::Subscriber;
use tracing_subscriber::{
    Layer as _,
    filter::{FilterExt as _, LevelFilter, Targets},
    fmt::MakeWriter,
    layer::SubscriberExt as _,
};

/// The target prefix of the client's own events.
const OWN_TARGET: &str = "pigeon_client";

/// The most verbose level of every target but the client's own.
const DEFAULT_LEVEL: LevelFilter = LevelFilter::WARN;

/// The most verbose level of the client's own events.
const OWN_LEVEL: LevelFilter = LevelFilter::INFO;

/// The user interface runtime and the window library: every crate of the
/// runtime the client links.
const WINDOW_TARGETS: [&str; 14] = [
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
];

/// The most verbose level of the window targets: the window and the page
/// runtime log addresses, window handles and URLs.
const WINDOW_CEILING: LevelFilter = LevelFilter::WARN;

/// The filter that holds every target of [`LOG_CAPS`] and of [`WINDOW_TARGETS`]
/// at its ceiling and lets the rest through.
fn caps() -> Targets {
    let window = WINDOW_TARGETS
        .iter()
        .map(|target| (*target, WINDOW_CEILING));
    let shared = LOG_CAPS
        .iter()
        .map(|cap| (cap.target, level_filter(cap.ceiling)));
    window.chain(shared).fold(
        Targets::new().with_default(LevelFilter::TRACE),
        |caps, (target, ceiling)| caps.with_target(target, ceiling),
    )
}

/// Maps a `LOG_CAPS` level to the filter of this binary's subscriber.
fn level_filter(ceiling: LogLevel) -> LevelFilter {
    ceiling.as_str().parse().unwrap_or(LevelFilter::OFF)
}

/// A subscriber that writes formatted events to `writer`, at the fixed levels
/// of this module and under `caps`.
pub fn subscriber<W>(writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let levels = Targets::new()
        .with_default(DEFAULT_LEVEL)
        .with_target(OWN_TARGET, OWN_LEVEL);
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(levels.and(caps()));
    tracing_subscriber::registry().with(layer)
}

#[cfg(test)]
mod tests;
