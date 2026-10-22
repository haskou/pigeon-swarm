// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a client with only non-platform cfg.
//!
//! Mentions in comments do not count: `#[cfg(target_os = "macos")]`.

/* A block comment: cfg(windows) */
const NOTE: &str = "cfg(target_arch = \"wasm32\") in a string does not count";

#[cfg(feature = "web")]
fn web_only() {}

#[cfg(test)]
mod tests {}

fn main() {
    let _ = (NOTE, cfg!(debug_assertions));
}
