// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of a recovery over a directory double that replaces the transport
//! only: seeds, keys, records and signatures are real, and the submodules that
//! activate, settle or resume make real profiles (Argon2id and a `SQLCipher`
//! file) over the double. The recovery against the real node stays in
//! `tests/it/recovery.rs` of `pigeon-libp2p-client`.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::recovery::publication::KeysRequest;
use crate::test_files::sibling;
use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, network_ids},
};
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::{RecordError, SeedError},
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

mod key_protection;
mod leftover;
mod listing;
mod over_cap;
mod removed;
mod removed_device;
mod resend;
mod room;
mod seed;
mod stale_node;
mod unfinished;

use super::*;
use crate::{
    error::{RecordCause, SdkError, SeedCause, TransportError},
    scripted::OneNode,
};

const SEED: &str = crate::test_support::seed::mother_text(pigeon_crypto::mothers::provisioning_a());
const OTHER_SEED: &str =
    crate::test_support::seed::mother_text(pigeon_crypto::mothers::provisioning_b());
/// The suffix of the key file beside the database (ADR 0008 section 2.10).
const KEY_FILE: &str = ".rootkey";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_hours(500_000)
    }
}

fn account_of(seed: &str) -> Account {
    Account::from_seed_bytes(seed.as_bytes(), RegistrationId::generate()).unwrap()
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// The `IdentityDoc` and a `DeviceList` of `seed`'s account at `version` that
/// lists one device under each of `ids`.
fn records(seed: &str, version: u64, ids: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let account = account_of(seed);
    let first = crate::test_support::signing::first_records(
        &account,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    (first.identity_doc, list_of(&account, version, ids))
}

fn list_of(account: &Account, version: u64, ids: &[u8]) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    for device_id in ids {
        devices
            .add(
                id(*device_id),
                pigeon_crypto::mothers::device_auth_public_key(),
            )
            .unwrap();
    }
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    crate::test_support::signing::device_list(
        &RecordSigner::new(&identity, &identity_pq).unwrap(),
        version,
        &devices,
    )
    .unwrap()
}

fn record(bytes: Vec<u8>) -> DirectoryResponse {
    DirectoryResponse::FetchRecord { record: bytes }
}

/// A candidate of the account of `SEED` that found its first device listed.
async fn candidate() -> RecoveryCandidate {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    begin(&node, SEED).await.unwrap()
}

async fn begin(node: &OneNode, seed: &str) -> Result<RecoveryCandidate, RecoveryError> {
    begin_recovery(node, "unused: the double needs no address", seed).await
}

#[tokio::test]
async fn a_seed_that_is_not_canonical_is_refused_before_any_connection() {
    let node = OneNode::answering(vec![]);
    let error = begin(&node, "too short").await.err().unwrap();
    assert!(matches!(
        error,
        RecoveryError::Seed(SeedCause(
            SeedError::InvalidCharacter { .. } | SeedError::TooShort
        ))
    ));
    assert_eq!(node.connections(), 0);
}

#[tokio::test]
async fn an_identity_the_node_does_not_hold_is_refused() {
    let node = OneNode::answering(vec![DirectoryResponse::error(ErrorCode::NotFound)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(error, RecoveryError::NoIdentity));
}

#[tokio::test]
async fn an_account_the_node_never_saw_is_refused_the_same_way() {
    let node = OneNode::answering(vec![DirectoryResponse::error(ErrorCode::UnknownAccount)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(error, RecoveryError::NoIdentity));
}

#[tokio::test]
async fn a_refusal_that_is_not_a_missing_record_is_not_taken_for_one() {
    let node = OneNode::answering(vec![DirectoryResponse::error(ErrorCode::Internal)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::Internal,
            ..
        }))
    ));
}

#[tokio::test]
async fn a_node_that_cannot_be_reached_is_a_transport_error_and_not_a_missing_identity() {
    let node = OneNode::unreachable();
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::Connect(_)))
    ));
}

#[tokio::test]
async fn the_identity_of_another_account_is_not_taken_for_the_one_asked() {
    // A typo derives another account; a node (or a man in the middle) that
    // answers with the document of the account the user meant must not make
    // the typo pass.
    let (other_doc, other_list) = records(OTHER_SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(other_doc), record(other_list)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(error, RecoveryError::IdentityDoc(_)));
}

#[tokio::test]
async fn a_document_signed_with_a_post_quantum_key_other_than_the_seeds_is_refused() {
    let account = account_of(SEED);
    let foreign = crate::test_support::seed::from_provisioning(OTHER_SEED.as_bytes()).unwrap();
    let identity = account.identity().unwrap();
    let foreign_pq = foreign.identity_pq().unwrap();
    let doc = RecordSigner::conflicting_identity_doc_for_tests(
        &identity,
        account.keys().unwrap(),
        &foreign_pq,
        FIRST_VERSION,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap();
    let node = OneNode::answering(vec![record(doc)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(error, RecoveryError::IdentityDoc(_)));
}

#[tokio::test]
async fn a_list_of_another_account_is_refused() {
    let (doc, _) = records(SEED, 1, &[1]);
    let (_, foreign_list) = records(OTHER_SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(foreign_list)]);
    let error = begin(&node, SEED).await.err().unwrap();
    assert!(matches!(
        error,
        RecoveryError::DeviceList(RecordCause(RecordError::WrongAccount))
    ));
}

#[tokio::test]
async fn a_list_with_one_device_leaves_id_two_for_the_new_device() {
    let (doc, list) = records(SEED, 4, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    let candidate = begin(&node, SEED).await.unwrap();
    assert_eq!(candidate.list_version(), 4);
    assert_eq!(
        candidate.device_id().unwrap(),
        SdkDeviceId::from_crypto(id(2))
    );
    assert_eq!(
        candidate.account_id().to_crypto(),
        account_of(SEED).account_id().unwrap()
    );
    assert_eq!(
        candidate
            .networks()
            .iter()
            .map(|id| id.as_proto().clone())
            .collect::<Vec<_>>(),
        network_ids(&[b"public".to_vec()]).unwrap()
    );
}

#[tokio::test]
async fn a_node_that_holds_the_document_and_not_the_list_is_refused() {
    for missing in [ErrorCode::NotFound, ErrorCode::UnknownAccount] {
        let (doc, _) = records(SEED, 1, &[1]);
        let node = OneNode::answering(vec![record(doc), DirectoryResponse::error(missing)]);

        let error = begin(&node, SEED).await.err().unwrap();

        assert!(matches!(error, RecoveryError::DeviceListMissing));
    }
}

#[tokio::test]
async fn a_seed_typed_with_separators_and_capitals_finds_the_same_account() {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    let typed = "ABCD EFGH-IJKL mnop qrst uvwx yz01 2345 6789 abcd efgh ijkl mnop qrst uvwx yz01";
    let candidate = begin(&node, typed).await.unwrap();
    assert_eq!(
        candidate.account_id().to_crypto(),
        account_of(SEED).account_id().unwrap()
    );
}

#[test]
fn a_served_record_that_does_not_verify_names_itself_and_leaves_its_cause_to_the_source() {
    use std::error::Error as _;

    let cause = RecordError::InvalidKey;
    let cases = [
        (
            RecoveryError::IdentityDoc(RecordCause(cause)),
            "the identity record the node served does not verify",
        ),
        (
            RecoveryError::DeviceList(RecordCause(cause)),
            "the device list the node served does not verify",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause.to_string()),
            "{text}"
        );
    }
}

fn request<'a>(
    account: &'a pigeon_core::account::Account,
    keys: &'a AccountKeys,
) -> KeysRequest<'a> {
    KeysRequest {
        account,
        keys,
        node_address: ADDRESS,
        clock: &TestClock,
    }
}

const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node";
