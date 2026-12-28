// SPDX-License-Identifier: AGPL-3.0-only
//! The target of a held contact through the owned handle (ADR 0021 section 2.16): refused for an
//! account that is no contact with no dial, and the reads that take it (the confirm of the senders
//! and the fetch of the profile) ask only the directory node of the roles and put nothing. The
//! account and its records are really signed; the node is the connector double.

use pigeon_crypto::mothers;
use pigeon_proto::directory::RecordKind;

use super::{
    fixture::{Home, card_of, split_roles, start, within},
    net::Script,
};
use crate::{
    ContactProfileFetch, TargetProvenance,
    error::SdkError,
    handle::{Handle, HandleError},
    identifiers::AccountId,
    test_profile_net::Peer,
};

/// The directory node the running handle reaches serves `bytes` as the record `kind` of `peer`.
fn serve(script: &Script, peer: &Peer, kind: RecordKind, bytes: Vec<u8>) {
    script.serve_names();
    script
        .names
        .serve(*peer.account_id().as_bytes(), kind, bytes);
}

/// The running handle adds the account of `seed` as a contact, from records its node serves.
async fn add(handle: &Handle, script: &Script, seed: &[u8; 64]) -> Peer {
    let peer = Peer::new(seed);
    let served = peer.served(1);
    serve(script, &peer, RecordKind::IdentityDoc, served.identity_doc);
    serve(script, &peer, RecordKind::DeviceList, served.device_list);
    handle
        .add_contact(&crate::NetworkId::public(), &card_of(&peer.account_id()))
        .await
        .unwrap();
    peer
}

/// The dials of each class so far: own, directory, outbound.
fn dials(script: &Script) -> (usize, usize, usize) {
    (
        Script::count(&script.own_connects),
        Script::count(&script.directory_connects),
        Script::count(&script.outbound_connects),
    )
}

#[tokio::test]
async fn the_target_of_an_account_that_is_no_contact_is_refused_with_no_dial() {
    within(async {
        let home = Home::new();
        let script = Script::new();
        let handle = start(&home, &script).await;
        let stranger = AccountId::from_crypto(Peer::new(mothers::provisioning_d()).account_id());
        let before = dials(&script);

        let refused = handle.target_of_contact(&stranger, &split_roles()).await;

        assert!(
            matches!(refused, Err(HandleError::Sdk(SdkError::ProfileNotAContact))),
            "{refused:?}"
        );
        assert_eq!(dials(&script), before, "no node was dialled");

        // Control: a held contact gets its target, with the stored account.
        let peer = add(&handle, &script, mothers::provisioning_d()).await;
        let before = dials(&script);
        let target = handle
            .target_of_contact(&AccountId::from_crypto(peer.account_id()), &split_roles())
            .await
            .unwrap();
        assert_eq!(target.account_bytes(), peer.account_id().as_bytes());
        assert_eq!(target.provenance(), TargetProvenance::Synthesized);
        assert_eq!(dials(&script), before, "the store only");
        handle.close().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn confirm_and_profile_fetch_of_a_synthesized_target_read_only_at_the_named_node() {
    within(async {
        let home = Home::new();
        let script = Script::new();
        let handle = start(&home, &script).await;
        let peer = add(&handle, &script, mothers::provisioning_d()).await;
        let account = AccountId::from_crypto(peer.account_id());
        let roles = split_roles();
        let target = handle.target_of_contact(&account, &roles).await.unwrap();
        serve(
            &script,
            &peer,
            RecordKind::Profile,
            peer.profile(1, "dee", ""),
        );
        let (own, directory, outbound) = dials(&script);
        let earlier = script.dialled_at("directory").len();

        let confirmed = handle
            .confirm_senders(&crate::NetworkId::public(), &target)
            .await
            .unwrap();
        let fetched = handle
            .fetch_contact_profile(&crate::NetworkId::public(), &target)
            .await
            .unwrap();

        assert_eq!(confirmed, account);
        assert!(
            matches!(fetched, ContactProfileFetch::Updated(_)),
            "{fetched:?}"
        );
        let (own_after, directory_after, outbound_after) = dials(&script);
        assert_eq!(own_after, own, "no class U connection");
        assert_eq!(
            outbound_after, outbound,
            "no class N connection: nothing put or sent"
        );
        assert!(directory_after > directory, "the directory was read");
        let asked = script.dialled_at("directory").split_off(earlier);
        assert!(
            asked.iter().all(|address| address == roles.named()),
            "only the directory node of the roles was asked: {asked:?}"
        );
        handle.close().await.unwrap();
    })
    .await;
}
