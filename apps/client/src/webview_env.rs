// SPDX-License-Identifier: AGPL-3.0-only
//! Environment variables of the system webview that weaken its protection.
//!
//! `WebKitGTK` reads switches of its own from the environment, so they never pass
//! the closed list of start arguments. A switch that exists will be set, by a
//! person who follows bad advice or by a launcher that was edited
//! (docs/security/desktop-client.md rule 36), so the client refuses to start
//! when one is set, as it does for `SSLKEYLOGFILE`. The error names the
//! variable and never prints its value.
//!
//! The list, with where each is read:
//!
//! - `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`: turns the sandbox of the web
//!   process off (`WebProcessPoolGLib.cpp`, `setSandboxEnabledInternal`).
//! - `WEBKIT_INSPECTOR_SERVER`, `WEBKIT_INSPECTOR_HTTP_SERVER`: open the remote
//!   inspector on an address and port, which reads and drives the page (the `WebKit`
//!   list of environment variables, `WebKitGTK` and `WPE`).
//! - `WEBKIT_A11Y_BUS_ADDRESS`: sends the accessibility tree of the page, with
//!   the text of a revealed field, to the bus at that address instead of the
//!   bus of the session (`WebProcessPoolGLib.cpp`,
//!   `platformInitializeWebProcess`).
//! - `AT_SPI_BUS_ADDRESS`: does the same for the page and the window (seen with a
//!   release build). A screen reader does not need it: the bus is found through
//!   the session. Flatpak sets it for the programs it starts, so a Flatpak
//!   package of the client needs another rule here.
//! - `SNAP_REVISION`: with `SNAP` and `SNAP_NAME`, as in a program that was started
//!   from a snap package, `WebKitGTK` runs the web process with no sandbox, also
//!   when the sandbox was asked for (seen with a release build). It takes all
//!   three, so refusing one is enough.
//! - `WEBKIT_INJECTED_BUNDLE_PATH`: the web process loads a library from the folder
//!   it names (seen with a release build).
//! - `WEBKIT_ENABLE_DEBUG_PERMISSIONS_IN_SANDBOX`: shows the web process more of the
//!   system than its sandbox does (seen with a release build).
//! - `GTK_DEBUG`: its value `interactive` opens the inspector of GTK on the
//!   window; no value of it is needed by the client.
//!
//! The variables are refused on every system: on macOS they change nothing,
//! and one list keeps the client free of a platform branch.

use std::ffi::OsString;
use std::fmt;

/// The variables that stop the start when they are set, whatever their value.
pub const REFUSED: [&str; 9] = [
    "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
    "WEBKIT_INSPECTOR_SERVER",
    "WEBKIT_INSPECTOR_HTTP_SERVER",
    "WEBKIT_A11Y_BUS_ADDRESS",
    "AT_SPI_BUS_ADDRESS",
    "SNAP_REVISION",
    "WEBKIT_INJECTED_BUNDLE_PATH",
    "WEBKIT_ENABLE_DEBUG_PERMISSIONS_IN_SANDBOX",
    "GTK_DEBUG",
];

/// A refused variable is set; holds its name only.
#[derive(Debug, PartialEq, Eq)]
pub struct WebviewSwitchSet {
    name: &'static str,
}

impl WebviewSwitchSet {
    /// The name of the variable that is set.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl fmt::Display for WebviewSwitchSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the {name} environment variable is set; refusing to start because it \
             weakens the sandbox of the webview, loads code into it, opens an inspector \
             on the window or sends what the window shows to another bus. Unset {name} \
             and start again",
            name = self.name
        )
    }
}

impl std::error::Error for WebviewSwitchSet {}

/// Refuses the first variable of [`REFUSED`] that `lookup` finds set, empty
/// values included.
///
/// # Errors
/// [`WebviewSwitchSet`] with the name of that variable.
pub fn refuse_switches(lookup: impl Fn(&str) -> Option<OsString>) -> Result<(), WebviewSwitchSet> {
    match REFUSED.into_iter().find(|name| lookup(name).is_some()) {
        Some(name) => Err(WebviewSwitchSet { name }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
