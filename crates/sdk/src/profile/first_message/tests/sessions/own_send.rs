// SPDX-License-Identifier: AGPL-3.0-only
//! A send to a sibling device of the own account (ADR 0011 section 2.6, R3 and
//! R4, and point 6 for an owner device; ADR 0027 section 2.2; case F7 send and
//! case F10 of the holder of the card). The holder is the active holder in the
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
use crate::profile::device_send::test_hook as send_hook;

/// What a send refused for the holder left behind: no bundle was asked for (so
/// no one-time prekey left the node), and `from` stores no session.
fn assert_refused_for_the_holder(refused: &Result<Vec<u8>, SdkError>, from: &Party, to: &Party) {
    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(DirectoryError::DeviceNotActive))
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

    let blob = send(&siblings.one, &mut siblings.two, b"to device two")
        .await
        .unwrap();

    assert_eq!(
        open(&siblings.two, &blob).unwrap().as_slice(),
        b"to device two"
    );
    assert_eq!(siblings.one.session_row_count(), 1);
    assert_eq!(siblings.one.row_for(&siblings.two).unwrap()[0], SEND_READY);
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn a_second_send_to_a_sibling_reuses_the_stored_session_and_takes_no_second_prekey() {
    let mut siblings = siblings().await;
    send(&siblings.one, &mut siblings.two, b"one")
        .await
        .unwrap();

    let second = send(&siblings.one, &mut siblings.two, b"two")
        .await
        .unwrap();

    assert_eq!(
        bundle_fetches(&siblings.two.served),
        1,
        "one bundle, one prekey"
    );
    assert_eq!(open(&siblings.two, &second).unwrap().as_slice(), b"two");
}

#[tokio::test]
async fn a_send_to_a_sibling_the_node_does_not_list_is_refused() {
    let mut siblings = unlisted_siblings().await;
    // The node serves a list on which only device 1 is: device 2 is not on it.
    let served = list_of(&siblings.one, 2, &alices_devices(&siblings.one));
    serve_list(&mut siblings.two, served).await;

    let refused = send(&siblings.one, &mut siblings.two, b"nobody home").await;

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

    let refused = send(&siblings.one, &mut siblings.two, b"stale node").await;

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

    let refused = send(&siblings.one, &mut siblings.two, b"stale node").await;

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

    let refused = send(&siblings.one, &mut siblings.two, b"stale node").await;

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

    let refused = send(&siblings.one, &mut siblings.two, b"races a revocation").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerBundle(DirectoryError::DeviceNotActive))
        ),
        "{refused:?}"
    );
    assert_eq!(siblings.one.session_row_count(), 0, "no session was stored");
}
