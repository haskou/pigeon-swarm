// SPDX-License-Identifier: AGPL-3.0-only
//! The refused switches of the webview.

use std::ffi::OsString;

use super::{REFUSED, refuse_switches};

/// A value that must never appear in the error.
const PLANTED: &str = "127.0.0.1:9222-planted";

fn only(set: &'static str, value: &'static str) -> impl Fn(&str) -> Option<OsString> {
    move |name| (name == set).then(|| OsString::from(value))
}

#[test]
fn each_switch_stops_the_start_with_its_name_and_not_its_value() {
    for name in REFUSED {
        let error = refuse_switches(only(name, PLANTED)).unwrap_err();
        assert_eq!(error.name(), name);
        let text = error.to_string();
        assert!(text.contains(name), "{text}");
        assert!(text.contains("refusing to start"), "{text}");
        assert!(
            !text.contains(PLANTED),
            "the value is never printed: {text}"
        );
    }
}

#[test]
fn an_empty_value_also_stops_the_start() {
    for name in REFUSED {
        assert!(refuse_switches(only(name, "")).is_err(), "{name}");
    }
}

#[test]
fn the_list_holds_the_sandbox_the_inspectors_the_accessibility_buses_and_the_bundle() {
    for name in [
        "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
        "WEBKIT_INSPECTOR_SERVER",
        "WEBKIT_INSPECTOR_HTTP_SERVER",
        "WEBKIT_A11Y_BUS_ADDRESS",
        "AT_SPI_BUS_ADDRESS",
        "SNAP_REVISION",
        "WEBKIT_INJECTED_BUNDLE_PATH",
        "WEBKIT_ENABLE_DEBUG_PERMISSIONS_IN_SANDBOX",
        "GTK_DEBUG",
    ] {
        assert!(REFUSED.contains(&name), "{name}");
    }
}

#[test]
fn without_a_switch_the_start_goes_on() {
    // Negative control: other variables, the harmless one of WebKitGTK among them.
    let lookup = |name: &str| {
        matches!(
            name,
            "WEBKIT_FORCE_SANDBOX" | "SNAP" | "HOME" | "SSLKEYLOGFILE_X"
        )
        .then(|| OsString::from("1"))
    };
    assert!(refuse_switches(lookup).is_ok());
    assert!(refuse_switches(|_| None).is_ok());
}
