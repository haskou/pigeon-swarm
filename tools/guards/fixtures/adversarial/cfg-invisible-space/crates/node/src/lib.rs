// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: an invisible space inside a platform cfg.

#[cfg‎(unix)]
pub fn on_unix() {}

#[cfg_attr‎(windows, inline)]
pub fn on_windows() {}

pub fn runtime() -> bool {
    cfg‎!(unix)
}
