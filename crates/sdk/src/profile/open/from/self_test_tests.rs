// SPDX-License-Identifier: AGPL-3.0-only
//! A process whose cryptographic self-test fails (ADR 0001 section 2.15) neither
//! opens nor creates a profile. The fault is planted from outside
//! (`pigeon_test_support::argon2_fault`), so the opens are the product's.

use std::path::Path;

use pigeon_test_support::{argon2_fault, child_test::run_child_test};

use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};
use crate::test_support::seed::PASSWORD;

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();
/// The folder the child works in; set on the child only.
const CHILD_FOLDER: &str = "PIGEON_SDK_SELF_TEST_FOLDER";
const CHILD_TEST: &str =
    "profile::open::from::self_test_tests::child_opens_one_profile_and_creates_another";

const OPENED: &str = "opened.db";
const CREATED: &str = "created.db";

/// Runs only inside the child started by the tests below.
#[test]
fn child_opens_one_profile_and_creates_another() {
    let Some(folder) = std::env::var_os(CHILD_FOLDER) else {
        return;
    };
    let folder = Path::new(&folder);
    let opened = Profile::open_existing_in(
        &folder.join(OPENED),
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    );
    let created = Profile::open_or_create(&folder.join(CREATED), PASSWORD.as_bytes(), SEED);
    println!("OPEN {}", outcome(opened));
    println!("CREATE {}", outcome(created));
}

fn outcome(result: Result<Profile, ProfileError>) -> String {
    match result {
        Ok(_) => "a profile".to_owned(),
        Err(error @ ProfileError::SelfTestFailed(_)) => format!("SelfTestFailed: {error}"),
        Err(error) => format!("another error: {error:?}"),
    }
}

/// The name and bytes of every file in `folder` but the lock files, which hold
/// no data.
fn files_of(folder: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_none_or(|extension| extension != "lock"))
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// A folder that holds the profile [`OPENED`], made by this healthy process.
fn folder_with_a_profile() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join(OPENED);
    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    folder
}

#[test]
fn a_failed_self_test_refuses_the_open_and_the_creation_and_writes_nothing() {
    let folder = folder_with_a_profile();
    let before = files_of(folder.path());
    let plant = tempfile::tempdir().unwrap();
    let Some(library) = argon2_fault::build(plant.path()) else {
        return;
    };

    let output = run_child_test(
        CHILD_TEST,
        &[
            (CHILD_FOLDER, folder.path().as_os_str()),
            ("LD_PRELOAD", library.as_os_str()),
        ],
        &[],
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let refusal = "SelfTestFailed: the cryptographic self-test failed\n";
    assert!(stdout.contains(&format!("OPEN {refusal}")), "{stdout}");
    assert!(stdout.contains(&format!("CREATE {refusal}")), "{stdout}");
    assert_eq!(files_of(folder.path()), before);
}

/// The control of the test above: the same child without the planted fault.
#[test]
fn without_the_fault_the_same_child_opens_and_creates() {
    let folder = folder_with_a_profile();

    let output = run_child_test(
        CHILD_TEST,
        &[(CHILD_FOLDER, folder.path())],
        &["LD_PRELOAD"],
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OPEN a profile\n"), "{stdout}");
    assert!(stdout.contains("CREATE a profile\n"), "{stdout}");
    assert!(folder.path().join(CREATED).exists());
}
