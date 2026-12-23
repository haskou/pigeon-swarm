// SPDX-License-Identifier: AGPL-3.0-only
//! A send to a sibling device of the own account (ADR 0011 section 2.6, R3 and
//! R4, and point 6 for an owner device; ADR 0027 section 2.2). The holder is the active holder in the
//! served own list (observed first), and never a key the kept list or the
//! observed set holds as revoked, also when a stale node still serves it as
//! active. Real profiles of one account; the directory is the only double.

use pigeon_crypto::error::DirectoryError;

use super::{
    confirmation::{alices_devices, serve_list},
    own_support::*,
    revoked_support::*,
    *,
};
use crate::error::PeerBundleCause;
use crate::profile::sessions::device_send::test_hook as send_hook;

/// What a send refused for the holder left behind: no bundle was asked for (so
/// no one-time prekey left the node), and `from` stores no session.
fn assert_refused_for_the_holder(refused: &Result<Vec<u8>, SdkError>, from: &Party, to: &Party) {
    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(
        bundle_fetches(&to.served),
        0,
        "no one-time prekey was taken"
    );
    assert_eq!(from.session_row_count(), 0, "no session was stored");
    assert_no_own_contact_or_trust(from);
}

#[tokio::test]
async fn a_send_to_an_active_sibling_seals_a_blob_the_sibling_opens() {
    let mut siblings = siblings().await;

    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();

    assert!(matches!(
        *open(&siblings.two, &blob).unwrap(),
        Received::Control
    ));
    assert_eq!(siblings.one.session_row_count(), 1);
    assert_eq!(siblings.one.row_for(&siblings.two).unwrap()[0], SEND_READY);
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn a_sibling_still_gets_through_while_the_profile_refuses_strangers() {
    let mut siblings = siblings().await;
    siblings.two.profile.set_refuses_strangers(true).unwrap();
    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();

    let opened = open(&siblings.two, &blob);

    assert!(
        matches!(opened.as_deref(), Ok(Received::Control)),
        "{opened:?}"
    );
    assert_no_own_contact_or_trust(&siblings.two);
}

#[tokio::test]
async fn seal_for_device_refuses_the_own_account_before_any_request() {
    let mut siblings = siblings().await;
    let requests = requests_made(&siblings.two.served);
    let prekeys = held_ids(&siblings.two);

    let refused = send(&siblings.one, &mut siblings.two, b"a text to myself").await;

    assert_eq!(refused.err(), Some(SdkError::OwnListAsContactList));
    assert_eq!(requests_made(&siblings.two.served), requests, "no request");
    assert_eq!(bundle_fetches(&siblings.two.served), 0, "no bundle");
    assert_eq!(held_ids(&siblings.two), prekeys, "no one-time prekey left");
    assert_eq!(siblings.one.session_row_count(), 0, "no session was stored");
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn a_sibling_send_carries_one_entry_naming_this_device() {
    let mut siblings = siblings().await;

    let blob = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();
    let mut opened = open_in_core(&siblings.two, &siblings.one, &blob);

    assert!(opened.is_control(), "no text goes to a sibling");
    let batch = opened.take_own_grant_batch().expect("the batch was held");
    let [entry] = batch.entries() else {
        panic!("one entry expected");
    };
    assert_eq!(entry.account_id(), siblings.one.account_id().as_bytes());
    assert_eq!(
        entry.device_key_hash(),
        &key_of(&siblings.one).device_address_hash()
    );
    let sent = own_mailbox_grant();
    assert_eq!(entry.grant().network_id(), sent.network_id());
    assert_eq!(entry.grant().mailbox_id(), sent.mailbox_id());
    assert_eq!(
        entry.grant().registration_version(),
        sent.registration_version()
    );
}

#[tokio::test]
async fn a_second_send_to_a_sibling_reuses_the_stored_session_and_takes_no_second_prekey() {
    let mut siblings = siblings().await;
    sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();

    let second = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();

    assert_eq!(
        bundle_fetches(&siblings.two.served),
        1,
        "one bundle, one prekey"
    );
    assert!(matches!(
        *open(&siblings.two, &second).unwrap(),
        Received::Control
    ));
}

#[tokio::test]
async fn a_send_to_a_sibling_the_node_does_not_list_is_refused() {
    let mut siblings = unlisted_siblings().await;
    // The node serves a list on which only device 1 is: device 2 is not on it.
    let served = list_of(&siblings.one, 2, &alices_devices(&siblings.one));
    serve_list(&mut siblings.two, served).await;

    let refused = sibling_send(&siblings.one, &mut siblings.two).await;

    assert_refused_for_the_holder(&refused, &siblings.one, &siblings.two);
}

#[tokio::test]
async fn a_send_to_a_sibling_the_kept_list_revoked_is_refused_on_a_stale_answer() {
    let mut siblings = siblings().await;
    // `one` kept a list that revokes the key of device 2; the node still serves
    // the older list that shows it active.
    let devices = revoking(
        both(&siblings.one, &siblings.two),
        2,
        &key_of(&siblings.two),
    );
    keep(&siblings.one, &list_of(&siblings.one, 3, &devices));

    let refused = sibling_send(&siblings.one, &mut siblings.two).await;

    assert_refused_for_the_holder(&refused, &siblings.one, &siblings.two);
}

#[tokio::test]
async fn a_send_to_a_sibling_the_kept_list_of_a_profile_with_no_baseline_revoked_is_refused() {
    let mut siblings = unanchored_siblings().await;
    // No anchor: the observed set is empty, so only the kept list knows. The
    // node still serves the list that shows the key active.
    let (one, two) = (&siblings.one, &siblings.two);
    let devices = revoking(both(one, two), 2, &key_of(two));
    keep_revoking(one, 3, &devices, &key_of(two));

    let refused = sibling_send(&siblings.one, &mut siblings.two).await;

    assert_refused_for_the_holder(&refused, &siblings.one, &siblings.two);
}

#[tokio::test]
async fn a_send_to_a_sibling_a_learned_list_revoked_is_refused_on_a_stale_answer() {
    let mut siblings = siblings().await;
    // Only the observed set knows: the kept list still lists the key as active.
    let devices = revoking(
        both(&siblings.one, &siblings.two),
        2,
        &key_of(&siblings.two),
    );
    learn_own(&siblings.one, &list_of(&siblings.one, 3, &devices));

    let refused = sibling_send(&siblings.one, &mut siblings.two).await;

    assert_refused_for_the_holder(&refused, &siblings.one, &siblings.two);
}

#[tokio::test]
async fn a_revocation_committed_between_the_bundle_and_the_commit_drops_the_blob() {
    let mut siblings = siblings().await;
    let (path, seed) = (
        siblings.one.directory.path().join("profile.db"),
        siblings.one.seed.clone(),
    );
    let other_handle =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), &seed))
            .unwrap();
    let devices = revoking(
        both(&siblings.one, &siblings.two),
        2,
        &key_of(&siblings.two),
    );
    let revoking_list = list_of(&siblings.one, 3, &devices);
    let (account_id, doc) = (siblings.one.account_id(), siblings.one.identity_doc.clone());
    let _hook = send_hook::set(move || {
        other_handle
            .keep_published_records(&account_id, &doc, &revoking_list)
            .unwrap();
    });

    let refused = sibling_send(&siblings.one, &mut siblings.two).await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(PeerBundleCause(
                DirectoryError::DeviceNotActive
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(siblings.one.session_row_count(), 0, "no session was stored");
}
