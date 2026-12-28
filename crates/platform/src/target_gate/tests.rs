// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal: the pure
//! predicate over `std::env::consts::OS` and `FAMILY`, the clearance it gives
//! and the refusal it answers.
//!
//! The first five tests are the core cases; the others
//! cover spelling, other unix kernels, the mapping of a
//! verdict to a clearance, and the fixed line. The predicate takes the two values
//! as arguments, so every target is tested on Linux.

use super::{TargetRefused, TargetVerdict, clear, target_verdict};

/// The line every refusal prints: no path, no name
/// of the refused target, no secret.
const REFUSAL_LINE: &str =
    "this platform is not supported yet: Pigeon Swarm runs only on Linux and macOS";

#[test]
fn linux_is_admitted() {
    assert_eq!(target_verdict("linux", "unix"), TargetVerdict::Admitted);
}

#[test]
fn windows_is_refused() {
    assert_eq!(target_verdict("windows", "windows"), TargetVerdict::Refused);
}

#[test]
fn macos_is_admitted() {
    assert_eq!(target_verdict("macos", "unix"), TargetVerdict::Admitted);
}

#[test]
fn freebsd_is_refused() {
    assert_eq!(target_verdict("freebsd", "unix"), TargetVerdict::Refused);
}

#[test]
fn wasm_is_outside_the_rule() {
    for os in ["unknown", "wasi", ""] {
        assert_eq!(
            target_verdict(os, "wasm"),
            TargetVerdict::OutsideTheRule,
            "{os}"
        );
    }
}

/// A unix family admits nothing by itself: every other unix kernel, Android
/// (a Linux kernel, but not the admitted target) included, is refused.
#[test]
fn every_other_unix_target_is_refused() {
    for os in [
        "android",
        "ios",
        "openbsd",
        "netbsd",
        "dragonfly",
        "illumos",
        "solaris",
        "haiku",
        "fuchsia",
    ] {
        assert_eq!(target_verdict(os, "unix"), TargetVerdict::Refused, "{os}");
    }
}

/// The admitted name `linux` is compared byte for byte: no case folding, no
/// prefix, no trimming.
#[test]
fn the_os_name_is_compared_byte_for_byte() {
    for os in [
        "Linux",
        "LINUX",
        "linux ",
        " linux",
        "linux\0",
        "linuxx",
        "linu",
        "gnu/linux",
    ] {
        assert_eq!(target_verdict(os, "unix"), TargetVerdict::Refused, "{os:?}");
    }
}

/// The second admitted name is compared byte for byte too: the Darwin kernel
/// name, another case or a trailing space is not `macos`.
#[test]
fn the_macos_name_is_compared_byte_for_byte() {
    for os in [
        "MacOS", "darwin", "macos ", "MACOS", " macos", "macos\0", "macosx", "maco",
    ] {
        assert_eq!(target_verdict(os, "unix"), TargetVerdict::Refused, "{os:?}");
    }
}

/// The family that is outside the rule is compared byte for byte too: a
/// spelling near `wasm` refuses like any unknown target.
#[test]
fn the_wasm_family_is_compared_byte_for_byte() {
    for family in ["WASM", "Wasm", "wasm32", "wasm ", "was"] {
        assert_eq!(
            target_verdict("unknown", family),
            TargetVerdict::Refused,
            "{family:?}"
        );
    }
}

/// A target the predicate does not know is refused: fail closed.
#[test]
fn an_unknown_or_empty_target_is_refused() {
    for (os, family) in [("", ""), ("", "unix"), ("none", ""), ("uefi", "")] {
        assert_eq!(
            target_verdict(os, family),
            TargetVerdict::Refused,
            "{os:?} {family:?}"
        );
    }
}

/// Only a refused verdict refuses; an admitted target and one outside the rule
/// are both cleared.
#[test]
fn a_refused_verdict_clears_nothing() {
    assert!(matches!(clear(TargetVerdict::Refused), Err(TargetRefused)));
    assert!(clear(TargetVerdict::Admitted).is_ok());
    assert!(clear(TargetVerdict::OutsideTheRule).is_ok());
}

/// The build that runs these tests: the predicate sees the real constants in
/// the order (OS, FAMILY), and the clearance of this build is given.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn this_linux_or_macos_build_is_admitted_and_cleared() {
    assert_eq!(
        target_verdict(std::env::consts::OS, std::env::consts::FAMILY),
        TargetVerdict::Admitted
    );
    assert!(super::clear_this_build().is_ok());
}

/// The refusal carries no data (its type has no field, so no path, no target
/// name and no secret can be in it) and prints the one fixed line.
#[test]
fn the_refusal_prints_the_fixed_line_and_carries_nothing() {
    assert_eq!(std::mem::size_of::<TargetRefused>(), 0);
    assert_eq!(TargetRefused.to_string(), REFUSAL_LINE);
    assert_eq!(format!("{TargetRefused:?}"), "TargetRefused");
}
