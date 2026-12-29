// SPDX-License-Identifier: AGPL-3.0-only
//! What a removal that stopped after the key file leaves, and what it does not.

use super::support::fixtures::{NO_EVENT, Profile, t1_locator_bytes};
use super::support::log::{Files, Log};
use pigeon_store::error::StoreError;
use pigeon_store::key_files::PlatformFiles;

#[test]
fn each_file_a_stopped_removal_can_leave_is_seen_alone() {
    let mut leftovers: Vec<(String, Vec<u8>)> = (2_u8..=5)
        .map(|kind| (format!(".locator-{kind:02x}"), vec![1, kind, 7]))
        .collect();
    leftovers.push((".locator-10".to_owned(), t1_locator_bytes(1)));
    leftovers.push((".t1-attempts".to_owned(), b"any bytes".to_vec()));
    leftovers.push((".chip-asked".to_owned(), Vec::new()));
    leftovers.push((".chip-asked".to_owned(), b"any bytes".to_vec()));
    leftovers.push((".locator-10".to_owned(), vec![0; 5000]));

    for file in [
        ".rootkey",
        ".locator-02",
        ".locator-10",
        ".t1-attempts",
        ".chip-asked",
    ] {
        for temporary in [".tmp", ".tmp-3"] {
            leftovers.push((format!("{file}{temporary}"), b"a sealed wrap".to_vec()));
        }
    }

    for (suffix, bytes) in leftovers {
        let profile = Profile::new();
        profile.write(&suffix, &bytes);
        let before = profile.snapshot();
        let log = Log::default();
        let files = Files::logging(&profile, &log);

        assert_eq!(
            profile.files(&files).removal_remains(),
            Ok(true),
            "{suffix}"
        );

        assert_eq!(profile.snapshot(), before, "{suffix}");
        assert_eq!(log.events(), NO_EVENT, "{suffix}: it only reads");
    }
}

#[test]
fn an_empty_path_and_the_files_of_no_removal_are_nothing_to_finish() {
    let profile = Profile::new();
    assert_eq!(profile.files(&PlatformFiles).removal_remains(), Ok(false));

    for suffix in [
        "",
        "-wal",
        ".rootkey",
        ".creating",
        ".lock",
        ".locator-20",
        "-wal.tmp",
        ".tmp",
        "x.locator-10",
    ] {
        profile.write(suffix, b"any bytes");
    }

    assert_eq!(profile.files(&PlatformFiles).removal_remains(), Ok(false));
}

#[test]
fn a_locator_that_cannot_be_read_is_an_error_and_never_an_absence() {
    let profile = Profile::new();
    pigeon_test_support::files::create_dir(profile.path(".locator-10")).unwrap();

    let looked = profile.files(&PlatformFiles).removal_remains();

    assert!(matches!(looked, Err(StoreError::Io(_))), "{looked:?}");
}
