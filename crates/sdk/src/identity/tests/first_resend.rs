// SPDX-License-Identifier: AGPL-3.0-only
//! A first publication whose records are signed and kept and that no node confirmed: the state
//! the profile reads at every open, and the resend that sends the same bytes again (ADR 0014
//! section 2.9.1).

use pigeon_core::registration::{FIRST_VERSION, PublicationRoom, test_support::first_batch};
use pigeon_crypto::{
    account::AccountId,
    device_bundle::sign_device_bundle,
    identity_records::RecordSigner,
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_proto::directory::{
    DeviceBundle, DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode,
    PrekeyBatch, RecordKind,
};

use super::{Created, TestClock, created_identity, node_at, reopened_profile_at};
use crate::{
    FirstPublication, PublishRequest, StoredNode,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    node_address::ConnectFailure,
    profile::{
        Profile,
        pending_publication::{PendingPublication, PublicationState},
    },
    scripted::{Dial, ScriptedDirectories, ScriptedNode},
    test_network::network,
    test_support::seed::publish_request,
};

const KEYS: usize = 3;

pub(super) fn request() -> PublishRequest {
    PublishRequest {
        node_address: node_at(1),
        ..publish_request(KEYS)
    }
}

pub(super) const IDENTITY_DOC: Op = Op::PublishRecord(RecordKind::IdentityDoc);
const DEVICE_LIST: Op = Op::PublishRecord(RecordKind::DeviceList);
const READ_BACK: Op = Op::FetchRecord(RecordKind::IdentityDoc);
pub(super) type Connector = Faulty<ScriptedDirectories>;

/// A connector whose first call of `op` ends in a timeout before it reaches the node, and every
/// other call is answered by an honest node.
fn losing_first(op: Op) -> (Connector, FaultPlan) {
    let plan = FaultPlan::new([Rule::on(op).call(1).fails(TransportError::TimedOut)]);
    (
        Faulty::new(ScriptedDirectories::honest(), plan.clone()),
        plan,
    )
}

/// A created identity whose first publication was lost at `op`: its records are signed and kept
/// and its witness is spent.
pub(super) async fn lost_at(op: Op) -> (Created, Connector, FaultPlan) {
    let mut created = created_identity();
    let (connector, plan) = losing_first(op);
    let published = created
        .identity
        .publish(&connector, &request(), &TestClock)
        .await;
    assert!(matches!(
        published,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    (created, connector, plan)
}

/// What a profile keeps of a first publication, as bytes, so that a call that must not change
/// it is compared with a snapshot.
#[derive(Debug, PartialEq, Eq)]
struct Kept {
    pending: Option<Vec<u8>>,
    floor: Option<Vec<u8>>,
    ledger: Option<Vec<u8>>,
    used_ids: usize,
    held_ids: Vec<u32>,
    own_records: Option<(Vec<u8>, Vec<u8>)>,
}

fn kept(profile: &Profile, account: &AccountId) -> Kept {
    Kept {
        pending: profile.stored_publication_record().unwrap(),
        floor: profile.stored_signed_floor_record().unwrap(),
        ledger: profile.stored_record("prekeys.custody.v1"),
        used_ids: profile.used_prekey_ids().unwrap().len(),
        held_ids: profile
            .load_held_private_prekeys()
            .map(|held| held.one_time_prekey_ids())
            .unwrap_or_default(),
        own_records: profile
            .published_records_crypto(account)
            .unwrap()
            .map(|records| {
                (
                    records.identity_doc_bytes().to_vec(),
                    records.device_list_bytes().to_vec(),
                )
            }),
    }
}

fn account_of(created: &Created) -> AccountId {
    created.identity.account.account_id().unwrap()
}

/// The sends that reached the connector, in order: every request but the reads.
fn sent(plan: &FaultPlan) -> Vec<DirectoryRequest> {
    plan.requests()
        .into_iter()
        .filter(|request| !matches!(request, DirectoryRequest::FetchRecord { .. }))
        .collect()
}

/// The signed bundle and batch the profile keeps.
fn kept_messages(profile: &Profile) -> (DeviceBundle, PrekeyBatch) {
    let PublicationState::Interrupted(pending) = profile.publication_state().unwrap() else {
        panic!("no publication is kept");
    };
    let (bundle, batch) = pending.messages();
    (bundle.clone(), batch.clone())
}

fn dials(plan: &FaultPlan) -> u32 {
    plan.calls(Op::Connect(Connection::Directory))
}

#[tokio::test]
async fn a_first_send_lost_after_signing_is_sent_again_byte_for_byte() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let account = account_of(&created);
    let before = kept(&created.identity.profile, &account);
    let (bundle, batch) = kept_messages(&created.identity.profile);
    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: node_at(1)
        }
    );
    assert!(created.identity.creation.is_none(), "the witness is spent");

    let published = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert_eq!(published.one_time_prekeys_stored, 3);
    assert_eq!(published.one_time_prekeys_rejected, 0);
    let (doc, list) = before.own_records.clone().unwrap();
    let record = |kind, record: &Vec<u8>| DirectoryRequest::PublishRecord {
        kind,
        record: record.clone(),
    };
    assert_eq!(
        sent(&plan),
        [
            record(RecordKind::IdentityDoc, &doc),
            record(RecordKind::IdentityDoc, &doc),
            record(RecordKind::DeviceList, &list),
            DirectoryRequest::PublishBundle(Box::new(bundle)),
            DirectoryRequest::PublishPrekeys(Box::new(batch)),
        ],
        "the lost request and the resend are the kept bytes"
    );
    let after = kept(&created.identity.profile, &account);
    assert_eq!(after.pending, None, "the node confirmed the publication");
    assert_eq!(after.floor, before.floor, "nothing was signed again");
    assert_eq!(after.own_records, before.own_records);
    assert_eq!(after.held_ids, before.held_ids);
    assert_eq!(after.used_ids, before.used_ids, "no id was drawn");
    assert!(created.identity.creation.is_none(), "no witness was taken");
    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
    let node = created.identity.profile.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), node_at(1));
}

#[tokio::test]
async fn a_first_publication_lost_at_each_request_is_finished_by_the_same_bytes() {
    for lost in [
        IDENTITY_DOC,
        DEVICE_LIST,
        Op::PublishBundle,
        Op::PublishPrekeys,
        READ_BACK,
    ] {
        let (created, connector, plan) = lost_at(lost).await;
        let account = account_of(&created);
        let before = kept(&created.identity.profile, &account);
        let (bundle, batch) = kept_messages(&created.identity.profile);
        let (doc, list) = before.own_records.clone().unwrap();
        let the_four = [
            DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                record: doc,
            },
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                record: list,
            },
            DirectoryRequest::PublishBundle(Box::new(bundle)),
            DirectoryRequest::PublishPrekeys(Box::new(batch)),
        ];

        created
            .identity
            .profile
            .resend_first_publication(&connector, &node_at(1), &TestClock)
            .await
            .unwrap_or_else(|error| panic!("lost at {lost:?}: {error:?}"));

        let all = sent(&plan);
        let (first_try, second_try) = all.split_at(all.len() - 4);
        assert_eq!(second_try, the_four, "lost at {lost:?}");
        assert_eq!(first_try, &the_four[..first_try.len()], "lost at {lost:?}");
        let after = kept(&created.identity.profile, &account);
        assert_eq!(after.floor, before.floor, "lost at {lost:?}");
        assert_eq!(after.own_records, before.own_records, "lost at {lost:?}");
        assert_eq!(
            created.identity.profile.first_publication().unwrap(),
            FirstPublication::Confirmed,
            "lost at {lost:?}"
        );
    }
}

#[tokio::test]
async fn a_reopened_profile_reads_unconfirmed_and_publishes_the_kept_records() {
    let (created, connector, plan) = lost_at(DEVICE_LIST).await;
    let Created {
        directory,
        seed,
        identity,
    } = created;
    drop(identity);
    let profile = reopened_profile_at(&directory.path().join("profile.db"), &seed).unwrap();
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: node_at(1)
        }
    );

    let published = profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert_eq!(published.one_time_prekeys_stored, 3);
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
    assert_eq!(
        sent(&plan).len(),
        2 + 4,
        "one lost request and the four sends"
    );
}

#[test]
fn a_created_profile_that_never_signed_reads_not_signed_after_a_reopen() {
    let created = created_identity();
    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::NotSigned
    );
    let Created {
        directory,
        seed,
        identity,
    } = created;
    drop(identity);

    let profile = reopened_profile_at(&directory.path().join("profile.db"), &seed).unwrap();

    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::NotSigned
    );
}

#[tokio::test]
async fn a_profile_that_never_signed_or_is_confirmed_sends_nothing() {
    let mut created = created_identity();
    let connector = ScriptedDirectories::honest();

    let never_signed = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await;
    assert_eq!(never_signed.err(), Some(SdkError::FirstRecordsNotKept));

    created
        .identity
        .publish(&connector, &request(), &TestClock)
        .await
        .unwrap();
    let requests = connector.requests();
    let confirmed = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await;
    assert_eq!(confirmed.err(), Some(SdkError::FirstRecordsNotKept));
    assert_eq!(connector.requests(), requests, "nothing was sent again");
    assert_eq!(connector.connections(), 2, "no connection was dialled");
}

/// The state a refused call carries: `None` unless it is a connect failure.
fn connect_state<T>(result: Result<T, SdkError>) -> Option<ConnectFailure> {
    match result {
        Err(SdkError::Transport(error)) => ConnectFailure::of(&error),
        Err(_) | Ok(_) => None,
    }
}

#[tokio::test]
async fn an_address_of_another_peer_is_refused_before_any_connection() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let account = account_of(&created);
    let before = kept(&created.identity.profile, &account);
    let (dialled, requests) = (dials(&plan), plan.requests().len());

    let refused = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(2), &TestClock)
        .await;

    assert_eq!(connect_state(refused), Some(ConnectFailure::NodeIdChanged));
    assert_eq!(dials(&plan), dialled, "no connection was dialled");
    assert_eq!(plan.requests().len(), requests, "no request was made");
    assert_eq!(kept(&created.identity.profile, &account), before);
}

#[tokio::test]
async fn an_address_that_names_no_node_is_refused_before_any_connection() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let dialled = dials(&plan);

    let refused = created
        .identity
        .profile
        .resend_first_publication(&connector, "/ip4/10.0.0.1/tcp/4001", &TestClock)
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Transport(TransportError::InvalidAddress))
    ));
    assert_eq!(dials(&plan), dialled);
}

#[tokio::test]
async fn another_address_of_the_same_node_is_served_and_kept() {
    let (created, connector, _plan) = lost_at(IDENTITY_DOC).await;
    // The peer id is the one of `node_at(1)`; the host differs.
    let other_host = node_at(1).replace("10.0.0.1", "10.0.0.77");
    assert_ne!(other_host, node_at(1));

    created
        .identity
        .profile
        .resend_first_publication(&connector, &other_host, &TestClock)
        .await
        .unwrap();

    let node = created.identity.profile.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), other_host);
}

/// The node that a person chose before the resend.
fn keep_node_9(profile: &Profile) {
    profile
        .keep_node(&StoredNode::from_text(&node_at(9)).unwrap())
        .unwrap();
}

fn kept_node(profile: &Profile) -> String {
    let node = profile.stored_node().unwrap().unwrap();
    node.address().to_string()
}

#[tokio::test]
async fn a_resend_that_a_node_took_replaces_the_kept_node() {
    let (created, connector, _plan) = lost_at(IDENTITY_DOC).await;
    keep_node_9(&created.identity.profile);

    created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert_eq!(kept_node(&created.identity.profile), node_at(1));
}

#[tokio::test]
async fn a_resend_that_no_node_took_leaves_the_kept_node() {
    let (created, _connector, _plan) = lost_at(IDENTITY_DOC).await;
    keep_node_9(&created.identity.profile);

    let refused = created
        .identity
        .profile
        .resend_first_publication(
            &ScriptedDirectories::new(&[Dial::ProvesAnother]),
            &node_at(1),
            &TestClock,
        )
        .await;

    assert!(matches!(refused, Err(SdkError::Transport(_))));
    assert_eq!(kept_node(&created.identity.profile), node_at(9));
}

#[tokio::test]
async fn a_node_that_proves_another_peer_gets_no_request_and_the_state_stays() {
    let (created, _connector, _plan) = lost_at(IDENTITY_DOC).await;
    let account = account_of(&created);
    let before = kept(&created.identity.profile, &account);
    let impostor = ScriptedDirectories::new(&[Dial::ProvesAnother]);

    let refused = created
        .identity
        .profile
        .resend_first_publication(&impostor, &node_at(1), &TestClock)
        .await;

    assert_eq!(connect_state(refused), Some(ConnectFailure::NodeIdChanged));
    assert_eq!(impostor.requests(), 0, "no request left");
    assert_eq!(
        impostor.connections(),
        1,
        "one connection, the one that sends"
    );
    assert_eq!(kept(&created.identity.profile, &account), before);
}

/// A bundle and a batch that this identity's device key signs over keys it does not hold, for
/// the node `peer_id`, and the private halves of those keys.
fn signed_over_other_keys(
    created: &Created,
    peer_id: &[u8],
) -> (DeviceBundle, PrekeyBatch, PrivatePrekeys) {
    let identity = &created.identity;
    let account = &identity.account;
    let (identity_key, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity_key, &identity_pq).unwrap();
    let key = identity.profile.device_key_for_test();
    let (public, mut private) = generate_static_prekeys_with_registration_id(
        &identity_key,
        account.device_id(),
        account.registration_id(),
        &TestClock,
    )
    .unwrap();
    let bundle = sign_device_bundle(key, signer.keys(), FIRST_VERSION, &public).unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut private,
        peer_id,
        FIRST_VERSION,
        PublicationRoom::check(0, KEYS).unwrap(),
    )
    .unwrap();
    (bundle, batch, private)
}

/// Replaces the kept publication of `identity` with `bundle` and `batch` for the node at
/// `address` whose peer id is `peer_id`.
fn replace_kept(
    profile: &Profile,
    peer_id: &[u8],
    address: &str,
    messages: (DeviceBundle, PrekeyBatch),
) {
    profile
        .keep_pending_publication(&PendingPublication::new(
            peer_id.to_vec(),
            address.to_owned(),
            messages.0,
            messages.1,
        ))
        .unwrap();
}

fn peer_of(address: &str) -> Vec<u8> {
    crate::linking_code::check_node_address(address)
        .unwrap()
        .1
        .to_bytes()
}

/// Asserts that the resend of `created` is refused as a mismatch, with no connection and no
/// change of what the profile keeps.
async fn assert_nothing_is_sent(created: Created, connector: &Connector, plan: &FaultPlan) {
    let account = account_of(&created);
    let before = kept(&created.identity.profile, &account);
    let (dialled, requests) = (dials(plan), plan.requests().len());

    let refused = created
        .identity
        .profile
        .resend_first_publication(connector, &node_at(1), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::KeptFirstRecordsDoNotMatch));
    assert_eq!(dials(plan), dialled, "no connection was dialled");
    assert_eq!(plan.requests().len(), requests, "no request was made");
    assert_eq!(kept(&created.identity.profile, &account), before);
}

#[tokio::test]
async fn a_kept_bundle_whose_static_pair_is_not_held_sends_nothing() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let (_, batch) = kept_messages(&created.identity.profile);
    let (bundle, _, _) = signed_over_other_keys(&created, &peer_of(&node_at(1)));
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        (bundle, batch),
    );

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_kept_batch_of_keys_that_are_not_held_sends_nothing() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let (bundle, _) = kept_messages(&created.identity.profile);
    let (_, batch, _) = signed_over_other_keys(&created, &peer_of(&node_at(1)));
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        (bundle, batch),
    );

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_kept_bundle_of_another_account_sends_nothing() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let (_, batch) = kept_messages(&created.identity.profile);
    let stranger = created_identity();
    let (bundle, _, _) = signed_over_other_keys(&stranger, &peer_of(&node_at(1)));
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        (bundle, batch),
    );

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_kept_batch_signed_for_another_node_sends_nothing_to_the_node_it_names() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let messages = kept_messages(&created.identity.profile);
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(2)),
        &node_at(2),
        messages,
    );
    let (dialled, requests) = (dials(&plan), plan.requests().len());

    let refused = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(2), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::KeptFirstRecordsDoNotMatch));
    assert_eq!(dials(&plan), dialled);
    assert_eq!(plan.requests().len(), requests);
}

#[tokio::test]
async fn the_kept_messages_put_back_by_the_same_construction_are_sent() {
    let (created, connector, _plan) = lost_at(IDENTITY_DOC).await;
    let messages = kept_messages(&created.identity.profile);
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        messages,
    );

    created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
}

#[tokio::test]
async fn a_kept_device_list_above_the_first_version_sends_nothing() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let account = &created.identity.account;
    let (identity_key, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity_key, &identity_pq).unwrap();
    let own_key = created.identity.profile.signer().public_key().unwrap();
    let devices = crate::test_support::seed::first_devices(account.device_id(), own_key);
    let second = crate::test_support::signing::device_list(&signer, 2, &devices).unwrap();
    let (doc, _) = kept(&created.identity.profile, &account_of(&created))
        .own_records
        .unwrap();
    created
        .identity
        .profile
        .keep_published_records(&account_of(&created), &doc, &second)
        .unwrap();

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_one_time_prekey_whose_private_half_is_gone_sends_nothing() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let (_, batch) = kept_messages(&created.identity.profile);
    created
        .identity
        .profile
        .spend_held_one_time_prekey(batch.one_time_prekeys[0].id);

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_kept_publication_with_no_own_records_sends_nothing() {
    let created = created_identity();
    let (bundle, batch, private) = signed_over_other_keys(&created, &peer_of(&node_at(1)));
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        (bundle, batch),
    );
    created
        .identity
        .profile
        .keep_private_prekeys(&private)
        .unwrap();
    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: node_at(1)
        }
    );
    let (connector, plan) = losing_first(IDENTITY_DOC);

    assert_nothing_is_sent(created, &connector, &plan).await;
}

/// A created identity that kept `list_of` as its own first list, a first publication signed for
/// the node at `node_at(1)` over keys it holds, and nothing else: only the kept list differs
/// between the callers.
fn unconfirmed_over_list(
    list_of: impl FnOnce(
        &RecordSigner<'_>,
        &pigeon_crypto::identity_records::device_list::DeviceSet,
    ) -> Vec<u8>,
) -> Created {
    let created = created_identity();
    let account = &created.identity.account;
    let (identity_key, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity_key, &identity_pq).unwrap();
    let own_key = created.identity.profile.signer().public_key().unwrap();
    let devices = crate::test_support::seed::first_devices(account.device_id(), own_key);
    let doc = signer
        .identity_doc(
            FIRST_VERSION,
            pigeon_core::registration::network_ids(&[b"public".to_vec()]).unwrap(),
            None,
        )
        .unwrap();
    created
        .identity
        .profile
        .keep_created_records(
            &account_of(&created),
            &doc,
            &list_of(&signer, &devices),
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    let (bundle, batch, private) = signed_over_other_keys(&created, &peer_of(&node_at(1)));
    replace_kept(
        &created.identity.profile,
        &peer_of(&node_at(1)),
        &node_at(1),
        (bundle, batch),
    );
    created
        .identity
        .profile
        .keep_private_prekeys(&private)
        .unwrap();
    created
}

#[tokio::test]
async fn a_first_list_that_holds_this_device_alone_is_sent() {
    let created = unconfirmed_over_list(|signer, devices| {
        crate::test_support::signing::device_list(signer, FIRST_VERSION, devices).unwrap()
    });
    let connector = ScriptedDirectories::honest();

    created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert_eq!(
        created.identity.profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
}

#[tokio::test]
async fn a_first_list_with_a_tombstone_sends_nothing() {
    let created = unconfirmed_over_list(|signer, devices| {
        let mut devices = devices.clone();
        let other = crate::profile::devices::own_observation::tests::new_key();
        devices
            .add(
                crate::profile::devices::own_observation::tests::device(2),
                other,
            )
            .unwrap();
        devices.revoke(&other).unwrap();
        crate::test_support::signing::device_list(signer, FIRST_VERSION, &devices).unwrap()
    });
    let (connector, plan) = losing_first(IDENTITY_DOC);

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_first_list_that_holds_another_device_sends_nothing() {
    let created = unconfirmed_over_list(|signer, devices| {
        let mut devices = devices.clone();
        devices
            .add(
                crate::profile::devices::own_observation::tests::device(2),
                crate::profile::devices::own_observation::tests::new_key(),
            )
            .unwrap();
        crate::test_support::signing::device_list(signer, FIRST_VERSION, &devices).unwrap()
    });
    let (connector, plan) = losing_first(IDENTITY_DOC);

    assert_nothing_is_sent(created, &connector, &plan).await;
}

#[tokio::test]
async fn a_refused_resend_signs_nothing_and_keeps_the_state() {
    let refusals = [
        (IDENTITY_DOC, DirectoryErrorCode::Stale),
        (DEVICE_LIST, DirectoryErrorCode::Stale),
        (Op::PublishBundle, DirectoryErrorCode::Stale),
        (Op::PublishPrekeys, DirectoryErrorCode::Stale),
        (DEVICE_LIST, DirectoryErrorCode::Conflict),
        (Op::PublishBundle, DirectoryErrorCode::DeviceNotActive),
    ];
    for (op, code) in refusals {
        let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
        let account = account_of(&created);
        let before = kept(&created.identity.profile, &account);
        plan.set_rules([Rule::on(op).answers(DirectoryResponse::error(code))]);

        let refused = created
            .identity
            .profile
            .resend_first_publication(&connector, &node_at(1), &TestClock)
            .await;

        assert!(
            matches!(
                refused,
                Err(SdkError::Transport(TransportError::DirectoryRefused { .. }))
            ),
            "{op:?} {code:?}"
        );
        assert_eq!(
            kept(&created.identity.profile, &account),
            before,
            "{op:?} {code:?}: the record, the counter and the keys stay"
        );
        assert!(matches!(
            created.identity.profile.first_publication().unwrap(),
            FirstPublication::Unconfirmed { .. }
        ));
    }
}

#[tokio::test]
async fn a_lost_read_back_confirms_no_batch_and_stays_unconfirmed() {
    let peer = peer_of(&node_at(1));
    let (created, connector, _plan) = lost_at(READ_BACK).await;
    let profile = &created.identity.profile;

    assert!(matches!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed { .. }
    ));
    assert!(
        profile.batch_unconfirmed_for_tests(&peer),
        "the node took all four sends and the batch is still not confirmed"
    );

    created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();

    assert!(!created.identity.profile.batch_unconfirmed_for_tests(&peer));
}

#[tokio::test]
async fn an_unconfirmed_first_publication_refills_nothing_and_the_refill_runs_after_the_finish() {
    let (created, connector, _plan) = lost_at(IDENTITY_DOC).await;
    let mut node = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
    let public = network(b"public");

    let attempt = created
        .identity
        .profile
        .keep_prekeys_for_tests(&mut node, &public)
        .await;

    assert!(!attempt.reached(), "no batch was handed to the node");
    assert!(node.into_node().requests.is_empty(), "nothing was sent");

    created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await
        .unwrap();
    let mut node = DirectoryClient::new(crate::scripted::MemoryDirectory::default());
    let attempt = created
        .identity
        .profile
        .keep_prekeys_for_tests(&mut node, &public)
        .await;
    assert!(attempt.reached(), "the refill runs after the finish");
    assert!(!attempt.is_unanswered());
}

#[tokio::test]
async fn a_damaged_pending_record_is_an_error_of_the_open_read() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    created
        .identity
        .profile
        .plant_record("publication.pending.v1", b"damaged");
    let dialled = dials(&plan);

    let read = created.identity.profile.first_publication();
    let resent = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await;

    assert!(matches!(
        read,
        Err(crate::profile::ProfileError::StoredRecordMalformed(
            crate::profile::StoredRecord::PendingPublication
        ))
    ));
    assert_eq!(resent.err(), Some(SdkError::KeptFirstRecordsDoNotMatch));
    assert_eq!(dials(&plan), dialled);
}

#[tokio::test]
async fn an_interrupted_recovery_or_linking_is_not_a_first_publication() {
    for (mark, value) in [("recovery.made.v1", &[1_u8][..]), ("", &[][..])] {
        let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
        if mark.is_empty() {
            created.identity.profile.plant_listing_seen_at_activation(2);
        } else {
            created.identity.profile.plant_record(mark, value);
        }
        let dialled = dials(&plan);

        assert_eq!(
            created.identity.profile.first_publication().unwrap(),
            FirstPublication::Confirmed,
            "{mark:?}"
        );
        let resent = created
            .identity
            .profile
            .resend_first_publication(&connector, &node_at(1), &TestClock)
            .await;
        assert_eq!(
            resent.err(),
            Some(SdkError::FirstRecordsNotKept),
            "{mark:?}"
        );
        assert_eq!(dials(&plan), dialled);
    }
}

#[tokio::test]
async fn a_first_keep_that_fails_keeps_none_of_its_records() {
    struct Planting<'a>(&'a (dyn Fn() + Sync));
    impl pigeon_crypto::clock::Clock for Planting<'_> {
        fn now(&self) -> std::time::SystemTime {
            (self.0)();
            TestClock.now()
        }
    }

    let created = created_identity();
    let private = super::private_prekeys_for(&created.identity, 1, 4242, 2);
    // A second handle of the file keeps a set of private prekeys while the identity signs: the
    // keep of the first publication then fails at its keys, after its records were written in
    // the same transaction.
    let planted = std::sync::Mutex::new(Some(private));
    let (path, seed) = (created.database_path(), created.seed.clone());
    let plant = || {
        if let Some(private) = planted.lock().unwrap().take() {
            let other = reopened_profile_at(&path, &seed).unwrap();
            other.keep_private_prekeys(&private).unwrap();
            other.forget_record("publication.signed.v1");
        }
    };
    let mut created = created;
    let account = account_of(&created);

    let refused = created
        .identity
        .publish(
            &ScriptedDirectories::honest(),
            &request(),
            &Planting(&plant),
        )
        .await;

    assert!(matches!(
        refused,
        Err(SdkError::Store(crate::error::StoreCause(
            pigeon_store::error::StoreError::Prekey(
                pigeon_store::error::PrekeyError::PrivatePrekeysAlreadyHeld
            )
        )))
    ));
    let state = kept(&created.identity.profile, &account);
    assert_eq!(state.pending, None, "no publication record");
    assert_eq!(state.floor, None, "no counter");
    assert_eq!(state.own_records, None, "no own records");
    assert_eq!(state.ledger, None, "no ledger entry");
}

#[tokio::test]
async fn a_removed_device_sends_no_kept_first_records() {
    let (created, connector, plan) = lost_at(IDENTITY_DOC).await;
    let dialled = dials(&plan);
    remove_this_device(&created);

    let refused = created
        .identity
        .profile
        .resend_first_publication(&connector, &node_at(1), &TestClock)
        .await;

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(dials(&plan), dialled);
}

/// Makes the device of `created` a removed one: a received list revokes its key and lists another
/// device (ADR 0027 section 2.4).
pub(super) fn remove_this_device(created: &Created) {
    let profile = &created.identity.profile;
    let account = &created.identity.account;
    let (identity_key, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity_key, &identity_pq).unwrap();
    let own_key = profile.signer().public_key().unwrap();
    let mut devices = crate::test_support::seed::first_devices(account.device_id(), own_key);
    devices
        .add(
            crate::profile::devices::own_observation::tests::device(2),
            crate::profile::devices::own_observation::tests::new_key(),
        )
        .unwrap();
    devices.revoke(&own_key).unwrap();
    let list = crate::test_support::signing::device_list(&signer, 2, &devices).unwrap();
    profile
        .observe_received_own_list(signer.keys().account_id(), signer.keys(), &list)
        .unwrap();
    assert!(matches!(
        profile.refuse_sending_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    ));
}
