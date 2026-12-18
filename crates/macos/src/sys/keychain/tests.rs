// SPDX-License-Identifier: AGPL-3.0-only
//! The real-keychain tests of the read (macOS only, ignored: they write to the login keychain of
//! the user who runs them and run only on the Mac, with `--run-ignored only`). The home folder
//! comes from `$HOME` here: the test checks the buffer, not the product's choice of keychain.

use std::path::PathBuf;

use super::*;

/// The service of the items these tests make: not one of the product's.
const TEST_SERVICE: &str = "pigeon-swarm-leaf-test";

fn login_keychain() -> Keychain {
    let home = std::env::var_os("HOME").expect("HOME is set on the Mac runner");
    let path = PathBuf::from(home).join("Library/Keychains/login.keychain-db");
    Keychain::open(&path).expect("the login keychain opens")
}

#[test]
#[ignore = "writes to the login keychain; run on the Mac only"]
fn the_password_buffer_reads_zero_before_it_is_freed() {
    turn_interaction_off().expect("interaction off");
    let keychain = login_keychain();
    let account = format!("m8-{}", std::process::id());
    let attributes = ItemAttributes {
        service: TEST_SERVICE,
        account: &account,
        label: "Pigeon Swarm leaf test",
    };
    let value = [0x5a_u8; 32];
    keychain
        .create(&attributes, &value)
        .expect("the test item is created");

    let mut seen_before_free = Vec::new();
    let read = keychain.read_value_inspected(TEST_SERVICE, &account, 32, |framework| {
        seen_before_free.extend_from_slice(framework);
    });
    keychain
        .delete(TEST_SERVICE, &account)
        .expect("the test item is deleted");

    let Ok(StoredValue::Value(read)) = read else {
        panic!("the value of the expected length is read");
    };
    assert_eq!(read.as_slice(), &value);
    assert_eq!(
        seen_before_free.len(),
        32,
        "the framework buffer had the stored length"
    );
    assert!(
        seen_before_free.iter().all(|byte| *byte == 0),
        "the framework buffer is zero before it is freed"
    );
}

#[test]
#[ignore = "writes to the login keychain; run on the Mac only"]
fn a_value_of_another_length_is_wiped_in_the_framework_buffer_and_not_returned() {
    turn_interaction_off().expect("interaction off");
    let keychain = login_keychain();
    let account = format!("m8-short-{}", std::process::id());
    let attributes = ItemAttributes {
        service: TEST_SERVICE,
        account: &account,
        label: "Pigeon Swarm leaf test",
    };
    keychain
        .create(&attributes, &[0xa5_u8; 31])
        .expect("the test item is created");

    let mut seen_before_free = Vec::new();
    let read = keychain.read_value_inspected(TEST_SERVICE, &account, 32, |framework| {
        seen_before_free.extend_from_slice(framework);
    });
    keychain
        .delete(TEST_SERVICE, &account)
        .expect("the test item is deleted");

    assert!(matches!(read, Ok(StoredValue::WrongLength(31))));
    assert!(seen_before_free.iter().all(|byte| *byte == 0));
}
