// SPDX-License-Identifier: AGPL-3.0-only
//! Step four is for the account, device and profile that the password confirmation of `send` was
//! spent for. A front end with two profiles open must not use the confirmation of A to link a
//! device to B: the call is refused before anything is fetched, signed or stored, and the pending
//! linking of A stays usable.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::verified_own_list::VerifiedOwnList as SdkVerifiedOwnList;
use pigeon_core::account::Account;
use pigeon_crypto::registration_id::RegistrationId;

use super::{confirmed, device, grants_held, publishes};
use crate::{
    DeviceAccount,
    linking::{
        PendingLinking,
        existing_side::existing::{
            StepFour, StepFourError,
            tests::scene::{PASSWORD, Scene, permanent_key},
        },
        test_support::{Existing, SEED},
    },
    profile::Profile,
};

const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// A profile bound to the account of `OTHER_SEED`, in its own folder.
fn profile_of_b() -> (Profile, tempfile::TempDir) {
    let folder = tempfile::tempdir().expect("folder");
    let profile =
        Profile::open_or_create(&folder.path().join("b.db"), PASSWORD.as_bytes(), OTHER_SEED)
            .expect("profile of b");
    (profile, folder)
}

fn pending_is_intact(scene: &mut Scene) {
    let pending: &mut PendingLinking = scene.device.pending().expect("the linking stays");
    assert!(pending.holds_reply());
    assert!(pending.account_number_confirmed());
}

fn nothing_happened(scene: &Scene) {
    assert_eq!(scene.node.requests(), Vec::new(), "no fetch, no publish");
    assert_eq!(publishes(scene), 0);
    assert_eq!(grants_held(scene), 0);
}

#[tokio::test]
async fn step_four_for_another_account_is_refused() {
    let mut scene = confirmed(&permanent_key()).await;
    let account_b = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let (profile_b, _folder) = profile_of_b();
    let refused = scene
        .device
        .apply_reply(StepFour {
            directory: &mut scene.directory,
            profile: &profile_b,
            account: &account_b.handle,
            identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                account_b.doc.clone(),
            ),
            identity_doc_bytes: &account_b.identity_doc,
            held_device_list: &SdkVerifiedOwnList::from_core(account_b.held_list()),
        })
        .await;
    assert!(matches!(
        refused,
        Err(StepFourError::NotTheAuthorizedAccount)
    ));
    nothing_happened(&scene);
    assert_eq!(profile_b.received_grants().expect("grants").len(), 0);
    pending_is_intact(&mut scene);
}

#[tokio::test]
async fn step_four_for_the_account_with_the_profile_of_another_is_refused() {
    let mut scene = confirmed(&permanent_key()).await;
    let (profile_b, _folder) = profile_of_b();
    let refused = scene
        .device
        .apply_reply(StepFour {
            directory: &mut scene.directory,
            profile: &profile_b,
            account: &scene.existing.handle,
            identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                scene.existing.doc.clone(),
            ),
            identity_doc_bytes: &scene.existing.identity_doc,
            held_device_list: &SdkVerifiedOwnList::from_core(scene.existing.held_list()),
        })
        .await;
    assert!(matches!(
        refused,
        Err(StepFourError::NotTheAuthorizedAccount)
    ));
    nothing_happened(&scene);
    pending_is_intact(&mut scene);
}

#[tokio::test]
async fn step_four_for_another_device_of_the_account_is_refused() {
    let mut scene = confirmed(&permanent_key()).await;
    let seed = crate::test_support::seed::from_provisioning(SEED).expect("seed");
    let second_device = DeviceAccount::of(Account::for_device(
        seed,
        device(2),
        RegistrationId::generate(),
    ));
    let refused = scene
        .device
        .apply_reply(StepFour {
            directory: &mut scene.directory,
            profile: &scene.profile,
            account: &second_device,
            identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                scene.existing.doc.clone(),
            ),
            identity_doc_bytes: &scene.existing.identity_doc,
            held_device_list: &SdkVerifiedOwnList::from_core(scene.existing.held_list()),
        })
        .await;
    assert!(matches!(
        refused,
        Err(StepFourError::NotTheAuthorizedAccount)
    ));
    nothing_happened(&scene);
    pending_is_intact(&mut scene);
}

#[tokio::test]
async fn after_a_refusal_the_authorized_account_still_links_the_device() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let account_b = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let (profile_b, _folder) = profile_of_b();
    let refused = scene
        .device
        .apply_reply(StepFour {
            directory: &mut scene.directory,
            profile: &profile_b,
            account: &account_b.handle,
            identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                account_b.doc.clone(),
            ),
            identity_doc_bytes: &account_b.identity_doc,
            held_device_list: &SdkVerifiedOwnList::from_core(account_b.held_list()),
        })
        .await;
    assert!(refused.is_err());
    let linked = scene.apply().await.expect("applied").expect("linked");
    assert_eq!(
        linked.device_key(),
        &SdkDeviceAuthPublicKey::from_crypto(key)
    );
}

/// The grant of the confirmation leaves the pending linking once: a step four
/// that finds none lists nothing, publishes nothing and ends the linking.
#[tokio::test]
async fn step_four_without_the_grant_of_the_confirmation_signs_and_sends_nothing() {
    let mut scene = confirmed(&permanent_key()).await;
    let _taken = scene
        .device
        .pending()
        .expect("the linking is pending")
        .take_grant()
        .expect("the grant of the confirmation");
    let refused = scene
        .device
        .apply_reply(StepFour {
            directory: &mut scene.directory,
            profile: &scene.profile,
            account: &scene.existing.handle,
            identity_doc: &crate::identifiers::VerifiedIdentityDoc::from_crypto(
                scene.existing.doc.clone(),
            ),
            identity_doc_bytes: &scene.existing.identity_doc,
            held_device_list: &SdkVerifiedOwnList::from_core(scene.existing.held_list()),
        })
        .await;
    assert!(matches!(
        refused,
        Err(StepFourError::NotTheAuthorizedAccount)
    ));
    assert_eq!(publishes(&scene), 0, "no list was signed and sent");
    assert_eq!(grants_held(&scene), 0);
    assert!(scene.device.pending().is_none(), "the linking is over");
}
