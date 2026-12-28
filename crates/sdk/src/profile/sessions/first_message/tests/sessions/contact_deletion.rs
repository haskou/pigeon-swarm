// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a contact at the profile (ADR 0011 section 2.6.7, "The tombstone"): real profiles,
//! real sessions, real signed lists, the copies a real seal queued. The contact record, the
//! sessions, the notices, the cached profile, the correspondent and trust records, the kept nodes, the received
//! grants, the fan-out record, the copies and the history of the first contact are gone but its
//! tombstone; a second contact is untouched; a fault inside the transaction leaves every row.

use pigeon_core::{
    inbox::intro_answers::AnswerKey,
    outbox::state::{CopyKind, DeliveryState, DropReason, Round, Trigger},
};
use pigeon_crypto::{account::AccountId, hex};
use pigeon_store::{
    contact_device_notices,
    contacts::{held_account_of_claim, load_tombstone},
    correspondents,
    error::StoreError,
    heard_from,
    kept_nodes::{self, KeptNodes},
    local_names::LocalName,
    public_profiles,
    received_grants::SenderDeviceAddress,
};

use super::{
    outbox::{address_of, send_queued, state_of},
    *,
};
use crate::{
    error::SdkError,
    profile::{QueueCopy, contact_deletion::fault_hook, directory::address::sender_address},
};

/// Every family of records that names an account, by the prefix of its record names.
const FAMILIES: [&str; 16] = [
    "contact.v1.",
    "contact.tombstone.v1.",
    "contact.profile.v1.",
    "contact.device_notices.v1.",
    "correspondent.v1.",
    "heard-from.v1.",
    "trust.v1.",
    "local-name.v1.",
    "kept-nodes.v1.",
    "grant.v1.",
    "linking.fanout.v1.",
    "session.v1.",
    "history.v1.",
    "outbox.q.v1.",
    "outbox.s.v1.",
    "outbox.t.v1.",
];

type Rows = Vec<(String, Vec<u8>)>;

/// Every row of every family whose name holds `account`, with its value.
pub(super) fn rows_of(owner: &Party, account: &AccountId) -> Rows {
    let digits = hex::encode(account.as_bytes());
    let database = &owner.profile.database;
    FAMILIES
        .iter()
        .flat_map(|prefix| database.names_with_prefix(prefix).unwrap())
        .filter(|name| name.contains(&digits))
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// `owner` holds `contact` and has a row of every family for it: the session and the contact of a
/// seal, a queued text, a text a node took, the history, the notices, a cached profile, a
/// correspondent record, the mark that it wrote, a trust record, a local name, a received grant
/// and a fan-out record.
pub(super) async fn hold_everything_of(
    owner: &Party,
    contact: &mut Party,
) -> (QueueCopy, QueueCopy) {
    let account = contact.account_id();
    let (_, taken) = send_queued(owner, contact, b"taken by a node").await;
    owner
        .profile
        .end_queued_copy(&contact.remote(), &taken.id, Trigger::NodeAccepted)
        .unwrap();
    let (_, queued) = send_queued(owner, contact, b"still queued").await;
    assert_eq!(owner.profile.record_sent_text(&account, b"history"), None);
    let database = &owner.profile.database;
    let digits = hex::encode(account.as_bytes());
    contact_device_notices::plant_row_for_a_test(database, &account, b"notices").unwrap();
    public_profiles::replace_contact(database, &account, None, &signed(1, b"profile")).unwrap();
    correspondents::add_for_a_test(database, &account).unwrap();
    heard_from::plant_row_for_a_test(database, &account, &[1]).unwrap();
    correspondents::trust::plant_row_for_a_test(database, &account, &[1, 1, 0, 0]).unwrap();
    owner
        .profile
        .set_contact_local_name(&account, &LocalName::new("a name of the user").unwrap())
        .unwrap();
    let nodes = KeptNodes::new(vec![b"node".to_vec()]).unwrap();
    database
        .transaction(|transaction| kept_nodes::set_in(transaction, &account, &nodes))
        .unwrap();
    let grant = format!("grant.v1.{digits}.{}.7075626c6963", "01".repeat(32));
    pigeon_store::received_grants::plant_row_for_a_test(database, &grant, b"grant").unwrap();
    owner.profile.plant_fanout(account.as_bytes()).unwrap();
    (taken, queued)
}

fn signed(version: u64, bytes: &[u8]) -> pigeon_store::contacts::SignedRecord {
    pigeon_store::contacts::SignedRecord::new(version, bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn a_deleted_contact_has_only_its_tombstone_left_and_another_contact_is_untouched() {
    let alice = party("alice", 3).await;
    let (mut bob, mut carol) = (party("bob", 3).await, party("carol", 3).await);
    let (taken, queued) = hold_everything_of(&alice, &mut bob).await;
    hold_everything_of(&alice, &mut carol).await;
    let carol_before = rows_of(&alice, &carol.account_id());
    for family in FAMILIES {
        let planted = carol_before
            .iter()
            .any(|(name, _)| name.starts_with(family));
        let written_by_the_delete = family.contains("tombstone") || family.contains("outbox.t.");
        assert!(planted || written_by_the_delete, "a row of {family}");
    }

    alice.profile.delete_contact(&bob.account_id()).unwrap();

    let left: Vec<String> = rows_of(&alice, &bob.account_id())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let finished = left
        .iter()
        .filter(|name| name.starts_with("outbox.t.v1."))
        .count();
    assert_eq!(finished, 2, "one finished record per copy: {left:?}");
    assert_eq!(left.len(), finished + 1, "{left:?}");
    assert!(
        left.iter()
            .any(|name| name.starts_with("contact.tombstone.v1."))
    );
    for copy in [&taken, &queued] {
        assert_eq!(
            alice
                .profile
                .queue_state(&address_of(&bob), &copy.id)
                .unwrap(),
            Some(DeliveryState::Dropped(DropReason::ContactGone))
        );
    }
    assert!(
        alice
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        held_account_of_claim(&alice.profile.database, bob.account_id().as_bytes()).unwrap(),
        None
    );
    assert!(
        load_tombstone(&alice.profile.database, &bob.account_id())
            .unwrap()
            .is_some()
    );
    assert_eq!(rows_of(&alice, &carol.account_id()), carol_before);
    assert!(
        alice
            .profile
            .contact_crypto(&carol.account_id())
            .unwrap()
            .is_some()
    );
    assert_eq!(
        state_of(&alice, &carol, &hold_queued_id(&alice, &carol)),
        Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
    );
}

/// The id of the one copy of `to` that is still queued.
fn hold_queued_id(owner: &Party, to: &Party) -> pigeon_core::outbox::MessageId {
    *owner
        .profile
        .queue_head(&address_of(to), &OwnMailboxes::unread(b"public"))
        .unwrap()
        .unwrap()
        .id()
}

#[tokio::test]
async fn a_fault_inside_the_transaction_leaves_every_row_in_place() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    hold_everything_of(&alice, &mut bob).await;
    let before = rows_of(&alice, &bob.account_id());
    let fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));

    let failed = alice.profile.delete_contact(&bob.account_id());

    assert!(matches!(failed, Err(SdkError::Store(_))), "{failed:?}");
    assert_eq!(
        rows_of(&alice, &bob.account_id()),
        before,
        "every row, no tombstone"
    );
    drop(fault);
    alice.profile.delete_contact(&bob.account_id()).unwrap();
}

/// The key of bound B1 of the answer to the one device of `peer` in the public network.
pub(super) fn answer_key_of(peer: &Party) -> AnswerKey<SenderDeviceAddress> {
    let device = peer.remote();
    AnswerKey::new(
        sender_address(device.account_id(), device.key()),
        public(),
        1,
    )
}

/// `owner` fetched the list of `peer` in this open and answered it once.
pub(super) fn fetched_and_answered(owner: &Party, peer: &Party) {
    let contact = owner
        .profile
        .contact_crypto(&peer.account_id())
        .unwrap()
        .unwrap();
    owner.profile.note_lists_fetched_for_a_test(&contact);
    owner
        .profile
        .intro_answers
        .begin(answer_key_of(peer))
        .unwrap()
        .stored();
    assert!(
        owner
            .profile
            .lists_fetched
            .confirm(&peer.remote())
            .is_some()
    );
}

#[tokio::test]
async fn a_deleted_contact_is_forgotten_by_the_fetched_lists_and_the_answers_of_this_open() {
    let alice = party("alice", 3).await;
    let (mut bob, mut carol) = (party("bob", 3).await, party("carol", 3).await);
    hold_everything_of(&alice, &mut bob).await;
    hold_everything_of(&alice, &mut carol).await;
    fetched_and_answered(&alice, &bob);
    fetched_and_answered(&alice, &carol);

    alice.profile.delete_contact(&bob.account_id()).unwrap();

    let lists = &alice.profile.lists_fetched;
    assert!(
        lists.confirm(&bob.remote()).is_none(),
        "bob's list is forgotten"
    );
    assert!(lists.confirm(&carol.remote()).is_some(), "carol's is kept");
    let answers = &alice.profile.intro_answers;
    assert!(
        answers.begin(answer_key_of(&bob)).is_some(),
        "bob is answered again"
    );
    assert!(
        answers.begin(answer_key_of(&carol)).is_none(),
        "carol keeps hers"
    );
}

#[tokio::test]
async fn a_delete_that_rolls_back_forgets_nothing() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    hold_everything_of(&alice, &mut bob).await;
    fetched_and_answered(&alice, &bob);
    let fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));

    let failed = alice.profile.delete_contact(&bob.account_id());

    assert!(matches!(failed, Err(SdkError::Store(_))), "{failed:?}");
    assert!(alice.profile.lists_fetched.confirm(&bob.remote()).is_some());
    assert!(
        alice
            .profile
            .intro_answers
            .begin(answer_key_of(&bob))
            .is_none()
    );
    drop(fault);
}
