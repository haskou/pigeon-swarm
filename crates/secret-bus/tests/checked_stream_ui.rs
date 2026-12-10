// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the checked bus stream (ADR 0008 section 2.7, "The
//! bus"): a connection to the Secret Service exists only inside `run_on_bus`,
//! which takes a `CheckedBusStream`, the stream `open_checked_stream` made after
//! the peer uid of the socket was checked. The stream opens one bus and is
//! spent by it; it is never made from a raw socket, cloned, defaulted, built by
//! hand or turned back into a socket; a `Bus` is never built by hand, cloned,
//! established outside `run_on_bus` or handed out of its worker.
//!
//! `tests/checked_stream_ui/fail/*.rs` each try one forbidden shape and must
//! **not compile**; the `.stderr` beside each file pins why, so a file that
//! stops compiling for another reason (a typo, a missing import) is caught.
//! `pass/*.rs` is the control: the permitted shapes compile.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-secret-bus --test checked_stream_ui`
//! and review the diff: every file must still complain about the shape its
//! name says.

#![cfg(target_os = "linux")]

#[test]
fn a_bus_is_reached_only_through_a_checked_stream() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/checked_stream_ui/pass/*.rs");
    cases.compile_fail("tests/checked_stream_ui/fail/*.rs");
}
