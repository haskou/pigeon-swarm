// SPDX-License-Identifier: AGPL-3.0-only
use super::{LIBSIGNAL_SOURCE, PinRow, PinSource, REVIEWED_PINS, pin_violations};
use crate::lockfile::LockedPackage;

fn package(name: &str, version: &str, source: Option<&str>, line: usize) -> LockedPackage {
    LockedPackage {
        name: name.into(),
        version: version.into(),
        source: source.map(Into::into),
        dependencies: Vec::new(),
        line,
    }
}

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn locked(name: &str, version: &str, source: Option<&str>) -> LockedPackage {
    package(name, version, source, 1)
}

const ROW: PinRow = PinRow {
    package: "digest",
    versions: &["0.10.7", "0.11.3"],
    source: PinSource::CratesIo,
};

#[test]
fn the_reviewed_pin_table_lists_each_package_once_with_versions() {
    let mut names: Vec<&str> = REVIEWED_PINS.iter().map(|row| row.package).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(before, names.len(), "a package has two rows");
    assert!(REVIEWED_PINS.iter().all(|row| !row.versions.is_empty()));
    for package in [
        "argon2",
        "password-hash",
        "digest",
        "sha2",
        "hkdf",
        "hmac",
        "rand",
        "rand_core",
        "getrandom",
        "tokio",
        "ml-dsa",
        "signature",
        "crypto-common",
        "web-sys",
        "libsignal-protocol",
    ] {
        assert!(names.contains(&package), "{package} has no pin row");
    }
}

#[test]
fn a_lock_that_matches_its_row_has_no_pin_problem() {
    let packages = [
        locked("digest", "0.11.3", Some(CRATES_IO)),
        locked("digest", "0.10.7", Some(CRATES_IO)),
    ];
    assert_eq!(pin_violations(&packages, &[ROW]), Vec::<String>::new());
}

#[test]
fn a_bumped_version_is_named_with_the_pinned_one() {
    let packages = [
        locked("digest", "0.11.4", Some(CRATES_IO)),
        locked("digest", "0.10.7", Some(CRATES_IO)),
    ];
    let found = pin_violations(&packages, &[ROW]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("locked at 0.10.7 and 0.11.4"));
    assert!(found[0].contains("reviewed pin is 0.10.7 and 0.11.3"));
}

#[test]
fn a_new_second_version_or_a_lost_version_is_named() {
    let extra = [
        locked("digest", "0.10.7", Some(CRATES_IO)),
        locked("digest", "0.11.3", Some(CRATES_IO)),
        locked("digest", "0.9.0", Some(CRATES_IO)),
    ];
    assert_eq!(pin_violations(&extra, &[ROW]).len(), 1);
    let lost = [locked("digest", "0.10.7", Some(CRATES_IO))];
    assert_eq!(pin_violations(&lost, &[ROW]).len(), 1);
}

#[test]
fn a_row_whose_package_left_the_lock_is_stale() {
    let found = pin_violations(&[locked("sha2", "0.11.1", Some(CRATES_IO))], &[ROW]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("not locked: remove the row"));
}

#[test]
fn a_local_or_git_package_with_the_pinned_name_and_version_is_not_the_pinned_one() {
    for source in [None, Some("git+https://example.test/digest#abc")] {
        let packages = [
            locked("digest", "0.10.7", source),
            locked("digest", "0.11.3", Some(CRATES_IO)),
        ];
        let found = pin_violations(&packages, &[ROW]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("not from the reviewed source"),
            "{found:?}"
        );
    }
}

#[test]
fn a_git_pin_needs_the_exact_source_string() {
    let row = PinRow {
        package: "libsignal-protocol",
        versions: &["0.1.0"],
        source: PinSource::Exact(LIBSIGNAL_SOURCE),
    };
    let right = [locked(
        "libsignal-protocol",
        "0.1.0",
        Some(LIBSIGNAL_SOURCE),
    )];
    assert_eq!(pin_violations(&right, &[row]), Vec::<String>::new());
    let moved = [locked(
        "libsignal-protocol",
        "0.1.0",
        Some("git+https://github.com/signalapp/libsignal?rev=0000#0000"),
    )];
    assert_eq!(pin_violations(&moved, &[row]).len(), 1);
}
