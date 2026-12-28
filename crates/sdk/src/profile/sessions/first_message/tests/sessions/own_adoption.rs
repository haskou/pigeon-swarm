// SPDX-License-Identifier: AGPL-3.0-only
//! The held own list adopts a served newer superset on a learning fetch (spec
//! section 3.10.4 point 4, "An owner device adopts and never joins"). Real
//! profiles of one account with real signed lists; the only double is the
//! directory connection, which serves what a node would. Three devices: `one`
//! is the device that learns, `two` is a sibling the kept list of `one` names,
//! and `three` is a sibling linked after the last keep of `one`.

use std::future::Future;

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::observation::observed_set::ObservedKeyState,
    mothers::{SignatureHalf, flipped_device_list},
};
use pigeon_store::{
    offered_keys::{self, OfferedKeys},
    own_device_notices,
};

use super::{
    confirmation::serve_list,
    own_support::{
        Siblings, both, first_message_to, keep, keep_revoking, list_of, revoking, sibling_send,
        siblings,
    },
    revoked_support::key_of,
    *,
};
use crate::{
    error::{SdkError, TransportError},
    identifiers::{AccountId, AccountKeys},
    own_recheck::{UniformDraw, check_own_device_list, check_own_device_list_crypto},
    port::{DirectoryConnector, SendPermit},
    scripted::MemoryDirectory,
};

/// The three devices of the account.
pub(super) struct Trio {
    pub(super) one: Party,
    pub(super) two: Party,
    pub(super) three: Party,
}

/// `one` and `two` keep and serve the list of version 2 that names both;
/// `three` is a device of the same account that no list of them names yet.
pub(super) async fn trio() -> Trio {
    let Siblings { one, two } = siblings().await;
    let three = party_as_device("sibling", 3, 3).await;
    Trio { one, two, three }
}

/// The devices of all three parties, every key active.
pub(super) fn all_three(trio: &Trio) -> DeviceSet {
    let mut devices = both(&trio.one, &trio.two);
    devices
        .add(trio.three.account.device_id(), key_of(&trio.three))
        .unwrap();
    devices
}

/// A list of the account at `version` over `devices`, each key first listed at
/// version 1: it is signed there first and the `added_at` carried, as a writer
/// copies it, so no list of a test gives a key a later `added_at` than the
/// lists before it (spec §3.10.4 point 7.1) and a superset stays one.
pub(super) fn first_listed(party: &Party, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let keys = party.account.keys().unwrap();
    let first = VerifiedOwnList::verify(list_of(party, 1, devices), keys).unwrap();
    list_of(party, version, first.devices())
}

/// The list of version 3 that names all three devices.
pub(super) fn third_version(trio: &Trio) -> Vec<u8> {
    first_listed(&trio.one, 3, &all_three(trio))
}

/// `party` fetches `list` as the node serves it now, on a learning exit.
pub(super) async fn learn_served(party: &mut Party, list: Vec<u8>) -> Result<(), SdkError> {
    serve_list(party, list).await;
    let served = party
        .served
        .fetch_device_list(*party.account_id().as_bytes())
        .await?;
    served.observe_to_learn(
        &party.profile,
        &party.account_id(),
        party.account.keys().unwrap(),
    )?;
    Ok(())
}

/// `party` fetches `list`, computed first so that it may borrow the scene.
macro_rules! learn_list {
    ($party:expr, $list:expr) => {{
        let list = $list;
        learn_served(&mut $party, list)
    }};
}
pub(super) use learn_list;

/// The bytes of the own list `party` holds.
pub(super) fn held_list(party: &Party) -> Vec<u8> {
    party
        .profile
        .published_records_crypto(&party.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

/// What the observed set of `party` shows for `key`.
pub(super) fn observed_state(party: &Party, key: &DeviceAuthPublicKey) -> Option<ObservedKeyState> {
    own_device_notices::load_observation(&party.profile.database, &party.account_id())
        .unwrap()
        .0
        .status(key)
        .map(|(_, state)| state)
}

pub(super) fn notice_count(party: &Party) -> usize {
    party.profile.pending_own_device_notices().unwrap().len()
}

/// `list` with its classical signature changed: the `XEdDSA` check fails.
pub(super) fn with_a_bad_classical_signature(list: &[u8]) -> Vec<u8> {
    flipped_device_list(list, SignatureHalf::Classical)
}

/// `list` with one bit of its ML-DSA-87 signature flipped: that check fails.
pub(super) fn with_a_bad_post_quantum_signature(list: &[u8]) -> Vec<u8> {
    flipped_device_list(list, SignatureHalf::PostQuantum)
}

/// A connector whose directory serves `list` as the `DeviceList` of any account.
struct ServesList(Vec<u8>);

impl DirectoryConnector for ServesList {
    type Node = MemoryDirectory;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<MemoryDirectory, TransportError>> + Send {
        let list = self.0.clone();
        async move {
            let mut directory = DirectoryClient::new(MemoryDirectory::default());
            directory
                .publish_record_proto(RecordKind::DeviceList, list, SendPermit::for_test())
                .await
                .unwrap();
            Ok(directory.into_node())
        }
    }
}

/// The draw that always picks the first node.
struct First;

impl UniformDraw for First {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
}

#[tokio::test]
async fn a_newer_served_superset_is_adopted_and_a_sibling_linked_after_the_last_keep_is_accepted() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    keep(&trio.three, &v3);
    serve_list(&mut trio.three, v3.clone()).await;
    let first = first_message_to(&trio.three, &mut trio.one).await;
    let refused = open(&trio.one, &first);
    assert!(
        matches!(refused, Err(ReceiveError::OwnHolderNotKept)),
        "the kept list does not name the sibling yet: {refused:?}"
    );

    let (id, keys) = (trio.one.account_id(), trio.one.account.keys().unwrap());
    check_own_device_list_crypto(
        &trio.one.profile,
        &ServesList(v3.clone()),
        &First,
        &crate::NetworkId::public(),
        &["node".to_owned()],
        &id,
        keys,
    )
    .await
    .unwrap();

    assert_eq!(
        held_list(&trio.one),
        v3,
        "the served list is adopted as served"
    );
    let received = open(&trio.one, &first).unwrap();
    assert!(matches!(*received, Received::Control));
    // The state is established in both directions.
    let reply = sibling_send(&trio.one, &mut trio.three).await.unwrap();
    assert!(matches!(
        *open(&trio.three, &reply).unwrap(),
        Received::Control
    ));
    let established = sibling_send(&trio.three, &mut trio.one).await.unwrap();
    assert!(!starts_session(&established), "an established message");
    assert!(matches!(
        *open(&trio.one, &established).unwrap(),
        Received::Control
    ));
}

#[tokio::test]
async fn an_attached_newer_list_is_never_adopted() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    keep(&trio.three, &v3);
    let first = first_message_to(&trio.three, &mut trio.one).await;
    let (before, notices) = (held_list(&trio.one), notice_count(&trio.one));

    let refused = open(&trio.one, &first);

    assert!(
        matches!(refused, Err(ReceiveError::OwnHolderNotKept)),
        "{refused:?}"
    );
    assert_eq!(held_list(&trio.one), before, "the kept bytes are unchanged");
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.three)),
        Some(ObservedKeyState::Listed),
        "the observed set learned the key"
    );
    assert_eq!(notice_count(&trio.one), notices + 1, "its notice is raised");
    assert!(!trio.one.profile.lists_fetched.served(), "no served answer");
}

#[tokio::test]
async fn an_equal_or_lower_served_list_is_not_adopted() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    // An equal version with other bytes and a key more: a fork, not a successor.
    learn_list!(trio.one, first_listed(&trio.one, 2, &all_three(&trio)))
        .await
        .unwrap();
    assert_eq!(held_list(&trio.one), before, "an equal version is a fork");

    // A lower version still teaches its tombstones to the observed set.
    keep(
        &trio.one,
        &first_listed(&trio.one, 3, &both(&trio.one, &trio.two)),
    );
    let kept = held_list(&trio.one);
    let lower = revoking(both(&trio.one, &trio.two), 2, &key_of(&trio.two));
    learn_list!(trio.one, first_listed(&trio.one, 2, &lower))
        .await
        .unwrap();

    assert_eq!(held_list(&trio.one), kept, "a lower version is not adopted");
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.two)),
        Some(ObservedKeyState::Revoked)
    );
    let holder = trio.one.profile.own_holder(trio.two.account.device_id());
    assert!(
        holder.unwrap().is_none(),
        "the tombstone denies the sibling"
    );
}

#[tokio::test]
async fn a_newer_served_list_that_is_not_a_superset_is_not_adopted() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    // (a) A kept key is missing.
    let mut without_two = DeviceSet::new();
    for party in [&trio.one, &trio.three] {
        without_two
            .add(party.account.device_id(), key_of(party))
            .unwrap();
    }
    learn_list!(trio.one, first_listed(&trio.one, 3, &without_two))
        .await
        .unwrap();
    assert_eq!(held_list(&trio.one), before, "a kept key is missing");

    // (c) A kept key is listed under a larger id.
    let mut larger_id = DeviceSet::new();
    larger_id
        .add(trio.one.account.device_id(), key_of(&trio.one))
        .unwrap();
    larger_id
        .add(DeviceId::new(9).unwrap(), key_of(&trio.two))
        .unwrap();
    learn_list!(trio.one, first_listed(&trio.one, 3, &larger_id))
        .await
        .unwrap();
    assert_eq!(held_list(&trio.one), before, "a kept key under a larger id");

    // (b) A key the kept list revoked is listed as active again.
    let revoked_two = revoking(both(&trio.one, &trio.two), 2, &key_of(&trio.two));
    keep_revoking(&trio.one, 3, &revoked_two, &key_of(&trio.two));
    let kept = held_list(&trio.one);
    learn_list!(trio.one, first_listed(&trio.one, 4, &all_three(&trio)))
        .await
        .unwrap();
    assert_eq!(held_list(&trio.one), kept, "a kept tombstone is undone");
}

#[tokio::test]
async fn no_adoption_while_an_offered_key_is_held() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let offered = OfferedKeys::default().with(key_of(&trio.three)).unwrap();
    offered_keys::replace(&trio.one.profile.database, None, &offered).unwrap();

    learn_list!(trio.one, third_version(&trio)).await.unwrap();

    assert_eq!(held_list(&trio.one), before, "a linking is not settled");
    // The control: with the key settled the same answer is adopted.
    trio.one
        .profile
        .forget_offered_key(&key_of(&trio.three))
        .unwrap();
    learn_list!(trio.one, third_version(&trio)).await.unwrap();
    let adopted = trio
        .one
        .profile
        .published_records_crypto(&trio.one.account_id());
    assert_eq!(adopted.unwrap().unwrap().device_list_crypto().version(), 3);
}

#[tokio::test]
async fn no_adoption_while_the_listing_is_unconfirmed() {
    let mut trio = trio().await;
    let (id, doc, before) = (
        trio.one.account_id(),
        trio.one.identity_doc.clone(),
        held_list(&trio.one),
    );
    // The records of a recovery that kept its first list and has an observed
    // set: written again, first, with the unconfirmed mark.
    trio.one.profile.database.delete("own.records.v1").unwrap();
    trio.one
        .profile
        .keep_first_unconfirmed_records(&id, &doc, &before)
        .unwrap();
    assert!(trio.one.profile.listing_unconfirmed().unwrap());

    learn_list!(trio.one, third_version(&trio)).await.unwrap();

    assert_eq!(held_list(&trio.one), before, "a recovery is not confirmed");
    // The control: once the served list confirms the listing, the same answer
    // is adopted.
    let confirming = VerifiedOwnList::verify(before, trio.one.account.keys().unwrap()).unwrap();
    let keys = trio.one.account.keys().unwrap();
    trio.one
        .profile
        .confirm_listing(&id, keys, &confirming)
        .unwrap();
    learn_list!(trio.one, third_version(&trio)).await.unwrap();
    let adopted = trio.one.profile.published_records_crypto(&id);
    assert_eq!(adopted.unwrap().unwrap().device_list_crypto().version(), 3);
}

#[tokio::test]
async fn the_public_check_adopts_a_served_list_and_refuses_an_empty_node_list() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    keep(&trio.three, &v3);
    serve_list(&mut trio.three, v3.clone()).await;
    let id = AccountId::from_crypto(trio.one.account_id());
    let keys = AccountKeys::from_crypto(trio.one.account.keys().unwrap().clone());

    let error = check_own_device_list(
        &trio.one.profile,
        &ServesList(Vec::new()),
        &First,
        &crate::NetworkId::public(),
        &[],
        &id,
        &keys,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SdkError::NoNodeAddress), "{error:?}");

    check_own_device_list(
        &trio.one.profile,
        &ServesList(v3.clone()),
        &First,
        &crate::NetworkId::public(),
        &["node".to_owned()],
        &id,
        &keys,
    )
    .await
    .unwrap();
    assert_eq!(
        held_list(&trio.one),
        v3,
        "the public check adopts the served list as the inner check does"
    );
}
