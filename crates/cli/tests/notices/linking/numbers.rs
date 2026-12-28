// SPDX-License-Identifier: AGPL-3.0-only
//! Test L4: an account number that is not confirmed links nothing. On the new
//! device (A3) it wipes what arrived, writes no profile and tells the existing
//! device, which ends with the A5 line; on the existing device (B6) it ends
//! the linking with the note that the seed was already sent. No new list is
//! signed either way.

use super::{
    NUMBERS_QUESTION_END, SENT_NOTE, Scene, failure, memory_slot, shown_code,
    up_to_the_account_numbers,
};
use pigeon_test_support::login_keychain;

#[test]
fn a_refused_account_number_on_the_new_device_wipes_what_it_received() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    let mut existing = scene.approve_link("warn");
    up_to_the_account_numbers(&mut new, &mut existing, &code);

    new.write_line("no");
    let new_run = new.finish();
    new_run
        .expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(
            "not linked: the account numbers were not confirmed; everything received was wiped \
             and nothing was written. The existing device was told.",
        ));
    assert!(!scene.new_profile.exists(), "no profile was written");

    existing.write_line("yes");
    existing
        .finish()
        .expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(&format!(
            "not linked: the new device said the account numbers differ; nothing was listed. \
             {SENT_NOTE}"
        )));
    assert_eq!(scene.served_version(), before, "no list was signed");
}

#[test]
fn a_refused_account_number_on_the_existing_device_lists_nothing() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    let mut existing = scene.approve_link("warn");
    up_to_the_account_numbers(&mut new, &mut existing, &code);

    existing.write_line("no");
    existing
        .finish()
        .expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(&format!(
            "not linked: the account numbers were not confirmed; nothing was listed. {SENT_NOTE}"
        )));
    assert_eq!(scene.served_version(), before, "no list was signed");

    // The new device still waits at its own question: Ctrl-C there wipes.
    assert!(new.err_has(NUMBERS_QUESTION_END));
    new.interrupt();
    new.finish().expect_code(1).expect_last_line(&failure(
        "cancelled: everything received was wiped and nothing was written",
    ));
    assert!(!scene.new_profile.exists(), "no profile was written");
}
