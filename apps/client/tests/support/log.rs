// SPDX-License-Identifier: AGPL-3.0-only
//! What the log tests share: a writer that keeps what the subscriber writes,
//! the two subscribers they install, and the scan for a planted text, the
//! start of a card text, or a run of hex digits as long as a key. A test
//! installs the global subscriber, so it runs in a process of its own (nextest
//! starts one per test).

use std::sync::{Arc, Mutex};

use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;

/// The longest run of hex digits that the log may hold: a key is 64 digits or
/// more.
pub const HEX_RUN_LIMIT: usize = 64;

/// The start of every card text: a log that holds it holds a card.
pub const CARD_TEXT_PREFIX: &str = "PIGEON://CARD/";

/// What the log writer keeps.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    pub fn text(&self) -> String {
        let bytes = self.0.lock().map(|bytes| bytes.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut held) = self.0.lock() {
            held.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Log {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

/// Which log the process installs.
#[derive(Clone, Copy)]
pub enum Installed {
    /// The subscriber of the client, as `main` installs it.
    Client,
    /// The client, the account library and the node adapter at every level.
    Everything,
}

/// Installs the global subscriber of `installed` over a new [`Log`].
pub fn install(installed: Installed) -> Log {
    let log = Log::default();
    let result = match installed {
        Installed::Client => {
            tracing::subscriber::set_global_default(pigeon_client::logging::subscriber(log.clone()))
        }
        Installed::Everything => {
            let ours = Targets::new()
                .with_target("pigeon_client", LevelFilter::TRACE)
                .with_target("pigeon_sdk", LevelFilter::TRACE)
                .with_target("pigeon_libp2p_client", LevelFilter::TRACE);
            let layer = tracing_subscriber::fmt::layer()
                .with_writer(log.clone())
                .with_ansi(false)
                .with_filter(ours);
            tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
        }
    };
    assert!(result.is_ok(), "a subscriber was already installed");
    // The log is wired: an event of the client's own target reaches the writer.
    tracing::info!(target: "pigeon_client::log_hygiene", "the log is live");
    assert!(log.text().contains("the log is live"), "the log is dead");
    log
}

/// The length of the longest run of hex digits in `text`.
fn longest_hex_run(text: &str) -> usize {
    let mut longest = 0;
    let mut run = 0;
    for character in text.chars() {
        run = if character.is_ascii_hexdigit() {
            run + 1
        } else {
            0
        };
        longest = longest.max(run);
    }
    longest
}

/// What is wrong with `log`: a planted text it holds, the start of a card text,
/// or a run of hex digits that is the shape of a key.
pub fn leaks(log: &str, planted: &[&str]) -> Vec<String> {
    let mut found: Vec<String> = planted
        .iter()
        .filter(|text| log.contains(**text))
        .map(|text| format!("the planted text of {} characters", text.len()))
        .collect();
    if log.contains(CARD_TEXT_PREFIX) {
        found.push("the start of a card text".to_owned());
    }
    if longest_hex_run(log) >= HEX_RUN_LIMIT {
        found.push("a run of hex digits as long as a key".to_owned());
    }
    found
}
