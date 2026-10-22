// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a client with platform cfg.

#[cfg(target_os = "macos")]
fn mac_only() {}

fn main() {
    if cfg!(windows) {
        mac_only();
    }
}
