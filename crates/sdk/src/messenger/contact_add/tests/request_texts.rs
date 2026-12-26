// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact whose message request is open accepts that request: the answer of the add
//! says how many texts of the request were deleted because the served list does not name the
//! device that sent them. Real profiles and signed records; only the node is scripted.

use super::*;

/// The number of deleted texts that the add of an account answers, and the number of texts in
/// the chat after it, when its open request holds `texts`: each says whether the served list
/// names the device that sent it.
async fn deleted_and_moved(texts: &[bool]) -> (usize, usize) {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let account = bob.account_id();
    let served = bob.served(1);
    scene
        .profile
        .accept_contact_crypto(&account, &served.identity_doc, &served.device_list)
        .unwrap();
    scene
        .profile
        .write_request_head_for_a_test(&account, 100)
        .unwrap();
    for (time_ms, listed) in (1..).zip(texts) {
        assert!(
            scene
                .profile
                .keep_request_text_for_a_test(&account, (time_ms, b"hello"), *listed)
        );
    }
    let node = address(1);
    let messenger = messenger(serving(&node, &account, &served), &scene);

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

    assert!(scene.profile.is_correspondent_crypto(&account).unwrap());
    let page = scene.profile.history_page(&account, None, 100).unwrap();
    (added.request_texts_deleted(), page.messages().len())
}

#[tokio::test]
async fn an_add_answers_the_exact_number_of_request_texts_it_deleted() {
    for (texts, deleted, moved) in [
        (&[][..], 0, 0),
        (&[true, true], 0, 2),
        (&[false, true, false], 2, 1),
        (&[false, false, false], 3, 0),
    ] {
        assert_eq!(
            deleted_and_moved(texts).await,
            (deleted, moved),
            "{texts:?}"
        );
    }
}
