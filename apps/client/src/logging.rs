// SPDX-License-Identifier: AGPL-3.0-only
//! The log filter of the client: stderr only, at levels no setting changes.
//!
//! The client reads no `RUST_LOG`: a desktop app has no console, and a person
//! never has to widen what it writes. Every target that is not the client's
//! own logs from `warn` up. A second filter, [`CAPS`], holds the targets the
//! client links at a ceiling, and every event must pass both, so no change of
//! the first filter can raise the second (the same design as
//! `crates/cli/src/logging.rs` and `crates/node/src/logging.rs`). The `log`
//! crate is not bridged into `tracing`, and nothing is written to a file or to
//! the system log (`docs/security/desktop-client.md` rules 32 and 33).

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

/// Targets that share one ceiling.
pub struct Cap {
    /// Module-path prefixes of the dependencies. A prefix matches on `::`
    /// boundaries, so `dioxus` does not cover `dioxus_core`: each crate is
    /// listed on its own.
    pub targets: &'static [&'static str],
    /// The most verbose level these targets may reach.
    pub ceiling: LevelFilter,
    /// What they can write above the ceiling.
    pub reason: &'static str,
}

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

/// The crates of libsignal and the crate they pull in for the cipher.
const SIGNAL_TARGETS: [&str; 2] = ["libsignal", "signal_crypto"];

/// The libp2p behaviours that warn once for every stream a peer opens.
const STREAM_TARGETS: [&str; 2] = ["libp2p_request_response", "libp2p_identify"];

/// The ceilings of the libraries the client links through the account library
/// and the node adapter, at the levels the CLI and the node hold them
/// (`crates/cli/src/logging.rs`, `crates/node/src/logging.rs`).
pub const CAPS: [Cap; 3] = [
    Cap {
        targets: &WINDOW_TARGETS,
        ceiling: LevelFilter::WARN,
        reason: "the window and the page runtime log addresses, window handles and URLs",
    },
    Cap {
        targets: &SIGNAL_TARGETS,
        ceiling: LevelFilter::WARN,
        reason: "libsignal logs account id hex and prekey ids at `info`",
    },
    Cap {
        targets: &STREAM_TARGETS,
        ceiling: LevelFilter::ERROR,
        reason: "a peer can make each warn a line per stream it opens",
    },
];

/// A subscriber that writes formatted events to `writer`, at the fixed levels
/// of this module and under [`CAPS`].
pub fn subscriber<W>(writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let levels = Targets::new()
        .with_default(DEFAULT_LEVEL)
        .with_target(OWN_TARGET, OWN_LEVEL);
    let caps = CAPS
        .iter()
        .flat_map(|cap| cap.targets.iter().map(|target| (*target, cap.ceiling)))
        .fold(
            Targets::new().with_default(LevelFilter::TRACE),
            |caps, (target, ceiling)| caps.with_target(target, ceiling),
        );
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(levels.and(caps));
    tracing_subscriber::registry().with(layer)
}

#[cfg(test)]
mod tests;
