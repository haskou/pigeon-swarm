// SPDX-License-Identifier: AGPL-3.0-only
//! The account number of the new device at step 3 (spec sections 3.2 and 3.6.4;
//! ADR 0025 sections 2.8.3, 2.8.4 and 2.7): the check code of the account the
//! accepted provisioning carries, never the step-2 check code of the temporary
//! account. The test whose linking is `Waiting` needs a real node and is in
//! `tests/it/linking_new_device/observer.rs`.

use pigeon_crypto::account::AccountId;

use super::{Existing, LinkingState, Scene, Watch, scene};
use crate::linking_code::CheckCode;

/// The seed of a second account, which differs from the scene's one in its
/// first character.
const OTHER_SEED: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

#[tokio::test]
async fn the_new_device_shows_the_account_number_of_the_accepted_provisioning() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    let shown = scene
        .linking
        .account_number()
        .expect("shown while accepted");
    let existing_account = scene.existing.account.account_id().expect("account id");
    assert_eq!(
        shown,
        CheckCode::of(&existing_account),
        "step 3 shows the account number of the existing device"
    );
    let seed = scene.linking.accepted().expect("held").seed();
    let from_the_seed = AccountId::of(
        &seed
            .identity()
            .expect("identity")
            .public_key()
            .expect("public key"),
    );
    assert_eq!(
        shown,
        CheckCode::of(&from_the_seed),
        "the number is the one of the account that the carried seed derives"
    );
}

#[tokio::test]
async fn the_new_device_account_number_is_not_the_step_two_check_code() {
    let mut scene = scene().await;
    let step_two = scene.provision_from(&scene.existing).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
    let shown = scene.linking.account_number().expect("shown");
    assert_ne!(
        shown.to_display_text(),
        step_two,
        "step 3 does not repeat the check code of the temporary account"
    );
    assert!(
        !shown.matches(&step_two),
        "the user's comparison with the step-2 text fails against the account number"
    );
}

#[tokio::test]
async fn the_new_device_shows_no_account_number_before_the_acceptance() {
    let scene = scene().await;
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert!(scene.linking.account_number().is_none());
}

#[tokio::test]
async fn the_new_device_shows_no_account_number_once_the_linking_is_over() {
    let mut scene = Scene::accepted().await;
    assert!(scene.linking.account_number().is_some());
    scene.linking.cancel().await;
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(
        scene.linking.account_number().is_none(),
        "nothing once wiped"
    );
}

#[tokio::test]
async fn two_accounts_give_account_numbers_that_do_not_match() {
    let mut first = Scene::accepted().await;
    let mut second = scene().await;
    let other = Existing::with_seed(OTHER_SEED, second.clock.as_ref());
    second.provision_from(&other).await;
    assert_eq!(second.linking.poll().await, Ok(Watch::Accepted));
    let first_number = first.linking.account_number().expect("first");
    let second_number = second.linking.account_number().expect("second");
    assert_ne!(first_number, second_number);
    assert!(
        !first_number.matches(&second_number.to_display_text()),
        "the number of another account's device is a mismatch"
    );
    first.linking.cancel().await;
}
