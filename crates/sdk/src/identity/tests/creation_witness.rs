// SPDX-License-Identifier: AGPL-3.0-only
//! The creation witness of an identity (ADR 0014 section 2.13): a first
//! publication takes it once, a spent or missing witness signs and sends
//! nothing, and a recovered identity never held one.

use super::{DeviceIdentity, TestClock, created_identity};
use pigeon_store::error::{PrekeyError, StoreError};

use crate::{
    directory::DirectoryClient,
    error::{SdkError, StoreCause},
    profile::{own_observation::tests::Scene, pending_publication::PublicationState},
    scripted::ScriptedNode,
    test_support::seed::publish_request,
};

/// What a refused first publication leaves: nothing sent, no id drawn, no
/// record kept, the publication state of a fresh profile.
fn assert_nothing_left(identity: &DeviceIdentity, directory: DirectoryClient<ScriptedNode>) {
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
    assert_eq!(identity.profile.used_prekey_ids().unwrap().len(), 0);
    assert!(identity.published_records().unwrap().is_none());
    assert!(matches!(
        identity.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[tokio::test]
async fn a_publication_whose_witness_is_spent_signs_nothing_and_sends_nothing() {
    let mut created = created_identity();
    created.identity.spend_creation_for_tests();
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let refused = created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::FirstRecordsAlreadySigned));
    assert_nothing_left(&created.identity, directory);
}

#[tokio::test]
async fn a_recovered_identity_holds_no_creation_witness() {
    let Scene { profile, .. } = Scene::new();
    let account = profile.stored_account().unwrap();
    let mut identity = DeviceIdentity::from_parts(account, profile).unwrap();
    assert!(identity.creation.is_none());
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let refused = identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::FirstRecordsAlreadySigned));
    assert_nothing_left(&identity, directory);
}

/// A created identity holds its witness until the publication takes it, and a
/// refusal before the signature (a request for more one-time prekeys than the
/// profile has room for) leaves it in place for the next try.
#[tokio::test]
async fn a_publication_refused_before_the_signature_keeps_the_witness() {
    let mut created = created_identity();
    assert!(created.identity.creation.is_some());
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));

    let refused = created
        .identity
        .publish_through(&mut directory, &publish_request(101), &TestClock)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::HeldPrekeysOverCap
        ))))
    ));
    assert!(
        created.identity.creation.is_some(),
        "a refusal that signs nothing does not spend the witness"
    );
}
