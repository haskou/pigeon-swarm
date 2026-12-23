// SPDX-License-Identifier: AGPL-3.0-only
//! Tests L6a, L6b and L5c: Ctrl-C (SIGINT) is a typed end with its line and
//! exit code 1. On the new device while its code is shown it withdraws the
//! invitation at the node, so the code is refused as expired or unknown; on
//! the existing device after the send it ends the pending linking, lists
//! nothing and says that the seed was already sent.

use super::{
    SEND_QUESTION_END, SENT_NOTE, Scene, W1, failure, memory_slot, shown_code,
    up_to_the_account_numbers,
};
use pigeon_test_support::login_keychain;

#[test]
fn an_aborted_link_withdraws_the_invitation_at_the_node() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    new.interrupt();
    // The run ends only after the node answered the withdraw, and its last
    // line is that answer: a withdraw the node did not confirm ends with the
    // "may still work" line, so this fails here, with that line, and never
    // waits on a code that is still live.
    new.finish()
        .expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(
            "cancelled: nothing was received; the code no longer works (at the latest when its \
             2 minutes end)",
        ));
    assert!(!scene.new_profile.exists());

    // L5c: the withdrawn code is refused at the node, before any question.
    // The withdraw was confirmed above, so the refusal does not depend on the
    // timing of a best-effort close.
    let mut existing = scene.approve_link("warn");
    existing.wait_err(W1);
    existing.write_line(&code);
    let run = existing.finish();
    run.expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(
            "nothing was sent: the linking code has expired or is unknown",
        ));
    assert!(!run.stderr.contains(SEND_QUESTION_END), "{}", run.stderr);
}

#[test]
fn ctrl_c_on_the_existing_device_after_the_send_lists_nothing() {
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

    existing.interrupt();
    existing
        .finish()
        .expect_code(1)
        .expect_no_password()
        .expect_last_line(&failure(&format!(
            "cancelled: nothing was listed. {SENT_NOTE}"
        )));
    assert_eq!(scene.served_version(), before, "no list was signed");

    new.interrupt();
    new.finish().expect_code(1);
    assert!(!scene.new_profile.exists());
}
