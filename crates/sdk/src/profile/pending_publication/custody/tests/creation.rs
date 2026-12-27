// SPDX-License-Identifier: AGPL-3.0-only
//! The ledger entry of the first batch of a new identity: written before the
//! keys are sealed and confirmed by the node's answer; and the first refill of
//! that identity over a damaged sequence record. A real creation and a real
//! profile on disk; the directory is the double of the identity tests.

use pigeon_crypto::{creation::GROUP_LEN, hex};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};
use pigeon_store::{
    batch_sequence,
    error::{PrekeyError, StoreError},
};

use pigeon_core::registration::custody::Ledger;

use super::{LEDGER_RECORD_NAME, StoredLedger, sorted};
use crate::profile::pending_publication::tests::publication;
use crate::test_support::seed::publish_request;
use crate::{
    directory::DirectoryClient,
    error::{SdkError, StoreCause},
    identity::{Confirmation, DeviceIdentity, begin_identity},
    profile::Profile,
    scripted::{MemoryDirectory, ScriptedNode, batch_in, counter_record},
};

const PASSWORD: &[u8] = b"custody creation test password";
const PUBLISHED_AT: u64 = 1_790_000_000;
/// The peer id the identity tests' directory double answers with.
const MEMORY_NODE: &[u8] = b"memory directory";

/// Characters of a group in the displayed text: its seed characters, then its
/// check letter.
const DISPLAYED_GROUP_LEN: usize = GROUP_LEN + 1;

struct Created {
    directory: tempfile::TempDir,
    seed: String,
    identity: DeviceIdentity,
}

fn created_identity() -> Created {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, seed) = pending
        .expose_for_display(|text| {
            let start = group * DISPLAYED_GROUP_LEN;
            let seed: String = text
                .chars()
                .enumerate()
                .filter(|(index, _)| index % DISPLAYED_GROUP_LEN < GROUP_LEN)
                .map(|(_, character)| character)
                .collect();
            (text[start..start + GROUP_LEN].to_owned(), seed)
        })
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    let directory = tempfile::tempdir().unwrap();
    let identity = confirmed
        .open_profile(&directory.path().join("profile.db"), PASSWORD)
        .unwrap();
    Created {
        directory,
        seed,
        identity,
    }
}

/// Another handle on the profile file of `created`.
fn other_handle(created: &Created) -> Profile {
    Profile::sharing_the_file(|| {
        Profile::open_or_create(
            &created.directory.path().join("profile.db"),
            PASSWORD,
            created.seed.as_bytes(),
        )
    })
    .unwrap()
}

/// The held keys and the ledger of the profile of `created`, read through
/// another handle on its file.
fn held_and_ledger(created: &Created) -> (Vec<u32>, Ledger) {
    let profile = other_handle(created);
    let held = sorted(profile.held_one_time_prekey_ids().unwrap());
    let ledger = StoredLedger::read(&profile.database, &held).unwrap().ledger;
    (held, ledger)
}

#[tokio::test]
async fn a_new_identity_keeps_its_first_batch_in_the_ledger_and_the_answer_confirms_it() {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    created
        .identity
        .publish_through(
            &mut directory,
            &publish_request(25),
            &ManualClock::at_unix_secs(PUBLISHED_AT),
        )
        .await
        .unwrap();

    let (held, ledger) = held_and_ledger(&created);
    assert_eq!(held.len(), 25);
    assert_eq!(
        sorted(ledger.all_ids()),
        held,
        "the ledger holds every held key"
    );
    assert_eq!(ledger.nodes()[0].peer_id, MEMORY_NODE);
    assert!(
        ledger.nodes()[0]
            .batches
            .iter()
            .all(|batch| batch.confirmed)
    );
}

#[tokio::test]
async fn a_batch_the_node_refused_is_in_the_ledger_unconfirmed() {
    let mut created = created_identity();
    let refusing = ScriptedNode::answering(vec![
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::error(ErrorCode::Stale),
    ]);
    let mut directory = DirectoryClient::new(refusing);

    let outcome = created
        .identity
        .publish_through(
            &mut directory,
            &publish_request(10),
            &ManualClock::at_unix_secs(PUBLISHED_AT),
        )
        .await;

    assert!(matches!(outcome, Err(SdkError::Transport(_))));
    let (held, ledger) = held_and_ledger(&created);
    assert_eq!(held.len(), 10, "the keys stay: the creation is sent again");
    assert_eq!(sorted(ledger.all_ids()), held);
    assert!(
        ledger.nodes()[0]
            .batches
            .iter()
            .all(|batch| !batch.confirmed)
    );
}

#[tokio::test]
async fn a_creation_over_a_damaged_ledger_fails_typed_and_holds_no_key() {
    let mut created = created_identity();
    let other_handle = other_handle(&created);
    other_handle
        .database
        .put(LEDGER_RECORD_NAME, &[1, 0, 1])
        .unwrap();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    let outcome = created
        .identity
        .publish_through(
            &mut directory,
            &publish_request(5),
            &ManualClock::at_unix_secs(PUBLISHED_AT),
        )
        .await;

    assert!(matches!(outcome, Err(SdkError::CustodyLedgerMalformed)));
    assert_eq!(other_handle.held_one_time_prekey_ids().unwrap().len(), 0);
}

#[tokio::test]
async fn a_creation_beside_a_held_set_fails_with_the_store_error_and_writes_no_ledger() {
    let mut created = created_identity();
    let other_handle = other_handle(&created);
    let (_, held) = publication(&other_handle);
    other_handle.keep_private_prekeys(&held).unwrap();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    let outcome = created
        .identity
        .publish_through(
            &mut directory,
            &publish_request(5),
            &ManualClock::at_unix_secs(PUBLISHED_AT),
        )
        .await;

    let error = outcome.err();
    assert!(
        matches!(
            error,
            Some(SdkError::Store(StoreCause(StoreError::Prekey(
                PrekeyError::PrivatePrekeysAlreadyHeld
            ))))
        ),
        "{error:?}"
    );
    assert!(
        other_handle
            .database
            .get(LEDGER_RECORD_NAME)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_created_identity_that_never_refilled_recovers_a_malformed_record_above_its_counter() {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(
            &mut directory,
            &publish_request(25),
            &ManualClock::at_unix_secs(PUBLISHED_AT),
        )
        .await
        .unwrap();
    let profile = other_handle(&created);
    assert_eq!(
        profile.stored_signed_floor_record().unwrap(),
        Some(counter_record(1, 1)),
        "the creation wrote the counter"
    );
    let record_name = format!("batch.sequence.v1.{}", hex::encode(MEMORY_NODE));
    profile.database.put(&record_name, b"damaged").unwrap();
    let node = ScriptedNode::answering(vec![DirectoryResponse::PublishPrekeys {
        stored: 100,
        rejected: 0,
    }]);
    let mut directory = DirectoryClient::new(node.named(MEMORY_NODE));

    let attempt = profile
        .refill_for_tests(&crate::test_network::network(b"public"), &mut directory)
        .await;

    attempt.result.unwrap();
    let requests = directory.into_node().requests;
    assert_eq!(requests.len(), 1);
    assert_eq!(batch_in(&requests[0]).sequence, 2);
    assert_eq!(
        batch_sequence::highest_sent(&profile.database, MEMORY_NODE).unwrap(),
        Some(2)
    );
    assert_eq!(
        profile.stored_signed_floor_record().unwrap(),
        Some(counter_record(1, 2))
    );
}
