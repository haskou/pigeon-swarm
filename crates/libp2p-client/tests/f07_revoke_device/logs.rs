// SPDX-License-Identifier: AGPL-3.0-only
//! The logs of the devices: every `tracing` event and span the product code
//! (the `sdk`, `core`, `crypto`, `store` and the libp2p stack under them)
//! emits in this process, kept as text by the shared `support::log_capture`.
//! The nodes are other processes and their logs are read from their pipes
//! (`NodeProcess::log_bytes`); this is the other half of the place "logs" of
//! the canary scan (spec section 7.3).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::sync::OnceLock;

use crate::support::log_capture::Capture;

fn capture() -> &'static OnceLock<Capture> {
    static CAPTURE: OnceLock<Capture> = OnceLock::new();
    &CAPTURE
}

/// Starts the capture in this process; a second call does nothing.
pub fn install() {
    // Another subscriber in this process would keep its place and the scene
    // would read an empty capture: `install` refuses that, the scan does not
    // read it.
    capture().get_or_init(Capture::install);
}

/// Everything captured so far.
pub fn bytes() -> Vec<u8> {
    capture()
        .get()
        .map_or_else(Vec::new, |capture| capture.text().into_bytes())
}
