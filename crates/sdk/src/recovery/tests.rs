// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of a recovery over a directory double that replaces the transport
//! only: seeds, keys, records and signatures are real, and the submodules that
//! activate, settle or resume make real profiles (Argon2id and a `SQLCipher`
//! file) over the double. The recovery against the real node stays in
//! `tests/it/recovery.rs`.

use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, network_ids},
};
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
mod over_cap;
mod removed;
mod resend;
mod room;
mod stale_node;

use super::*;
use crate::{
    error::{SdkError, TransportError},
    port::DirectoryConnector,
    scripted::ScriptedNode,
};

const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const OTHER_SEED: &str = "0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// The suffix of the key file beside the database (ADR 0008 section 2.10).
const KEY_FILE: &str = ".rootkey";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_hours(500_000)
    }
}

/// A connector that hands out one scripted node, once, and counts connections.
struct OneNode {
    node: Mutex<Option<ScriptedNode>>,
    connections: AtomicUsize,
}

impl OneNode {
    fn answering(answers: Vec<DirectoryResponse>) -> Self {
        Self {
            node: Mutex::new(Some(ScriptedNode::answering(answers))),
            connections: AtomicUsize::new(0),
        }
    }

    /// A connector whose node cannot be reached: a connection is counted and
    /// fails.
    fn unreachable() -> Self {
        let node = Self::answering(vec![]);
        drop(node.node.lock().unwrap().take());
        node
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl DirectoryConnector for OneNode {
    type Node = ScriptedNode;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl std::future::Future<Output = Result<ScriptedNode, TransportError>> + Send {
        self.connections.fetch_add(1, Ordering::SeqCst);
        let node = self.node.lock().unwrap().take();
        std::future::ready(node.ok_or(TransportError::connect(std::io::Error::other("used"))))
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
    let first = crate::test_signing::first_records(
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
                DeviceAuthKey::generate_for_tests()
                    .unwrap()
                    .public_key()
                    .unwrap(),
            )
            .unwrap();
    }
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    crate::test_signing::device_list(
        &RecordSigner::new(&identity, &identity_pq).unwrap(),
        version,
        &devices,
    )
    .unwrap()
}

fn record(bytes: Vec<u8>) -> DirectoryResponse {
    DirectoryResponse::FetchRecord { record: bytes }
}

/// The file beside `database` that ends in `suffix`.
fn sibling(database: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}{suffix}", database.display()))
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
        RecoveryError::Seed(SeedError::InvalidCharacter { .. } | SeedError::TooShort)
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
    let foreign = crate::test_seed::from_provisioning(OTHER_SEED.as_bytes()).unwrap();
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
        RecoveryError::DeviceList(RecordError::WrongAccount)
    ));
}

#[tokio::test]
async fn a_list_with_one_device_leaves_id_two_for_the_new_device() {
    let (doc, list) = records(SEED, 4, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    let candidate = begin(&node, SEED).await.unwrap();
    assert_eq!(candidate.list_version(), 4);
    assert_eq!(candidate.device_id().unwrap(), id(2));
    assert_eq!(
        candidate.account_id(),
        &account_of(SEED).account_id().unwrap()
    );
    assert_eq!(
        candidate.networks(),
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
        candidate.account_id(),
        &account_of(SEED).account_id().unwrap()
    );
}

#[test]
fn a_served_record_that_does_not_verify_names_itself_and_leaves_its_cause_to_the_source() {
    use std::error::Error as _;

    let cause = RecordError::InvalidKey;
    let cases = [
        (
            RecoveryError::IdentityDoc(cause),
            "the identity record the node served does not verify",
        ),
        (
            RecoveryError::DeviceList(cause),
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
