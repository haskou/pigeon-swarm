// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the exit of a stuck publication up to its first connection,
//! over a directory double that replaces the transport only: the gate, the open,
//! the preview binding and the state of the profile are all decided before the
//! first connection. Seeds, keys, records, signatures and profiles are real. The
//! exit itself (the live resend and the revocation) runs against the real node in
//! `tests/it/recovery/restored_beyond_window.rs`.

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};
use pigeon_proto::directory::DirectoryResponse;
use pigeon_store::error::{KeyFileError, StoreError};

use super::StuckExit;
use crate::{
    error::TransportError,
    mailbox_vault::MailboxVault,
    port::DirectoryConnector,
    profile::{Profile, ProfileError, RemovalPreview},
    recovery::{GateResult, RecoveryCandidate, RecoveryError, begin_recovery},
    scripted::ScriptedNode,
};

const SEED: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"a password for the stuck exit tests";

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

/// A candidate that found the account of `SEED` with its first device listed.
async fn candidate() -> RecoveryCandidate {
    let account = Account::from_seed_bytes(SEED.as_bytes(), RegistrationId::generate()).unwrap();
    let first = crate::test_signing::first_records(
        &account,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            DeviceId::new(1).unwrap(),
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let list = crate::test_signing::device_list(
        &RecordSigner::new(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
        )
        .unwrap(),
        1,
        &devices,
    )
    .unwrap();
    let node = OneNode::answering(vec![
        DirectoryResponse::FetchRecord {
            record: first.identity_doc,
        },
        DirectoryResponse::FetchRecord { record: list },
    ]);
    begin_recovery(&node, "unused: the double needs no address", SEED)
        .await
        .unwrap()
}

/// A profile of the account of `SEED` at `name` in `directory`, closed again
/// (two profiles of one file cannot be alive), with the preview it gives. Every
/// profile has a key of its own, so two of them share an account and an id and
/// differ in the key.
fn profile_at(directory: &tempfile::TempDir, name: &str) -> (PathBuf, RemovalPreview) {
    let path = directory.path().join(name);
    let profile = Profile::open_or_create(&path, PASSWORD, SEED.as_bytes()).unwrap();
    let preview = profile.removal_preview().unwrap();
    (path, preview)
}

async fn exit_over(
    connector: &OneNode,
    path: &Path,
    gate: GateResult,
    preview: RemovalPreview,
) -> Result<StuckExit, RecoveryError> {
    candidate()
        .await
        .give_up_stuck_publication(connector, path, PASSWORD, gate, preview, &TestClock)
        .await
}

#[tokio::test]
async fn the_gate_is_asked_before_the_profile_is_opened_and_before_a_connection() {
    let directory = tempfile::tempdir().unwrap();
    let (_made, preview) = profile_at(&directory, "made.db");
    let missing = directory.path().join("missing.db");
    let connector = OneNode::answering(vec![]);

    let refused = exit_over(&connector, &missing, GateResult::Refused, preview)
        .await
        .err()
        .unwrap();

    // With a gate that passes, the same call fails on the open instead: the gate
    // comes first.
    assert!(matches!(refused, RecoveryError::GateRefused), "{refused}");
    assert_eq!(connector.connections(), 0);
}

#[tokio::test]
async fn a_passed_gate_goes_on_to_the_open_of_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let (_made, preview) = profile_at(&directory, "made.db");
    let missing = directory.path().join("missing.db");
    let connector = OneNode::answering(vec![]);

    let error = exit_over(&connector, &missing, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();

    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::Store(StoreError::KeyFile(
                KeyFileError::NoProfile
            )))
        ),
        "{error}"
    );
    assert_eq!(connector.connections(), 0);
}

#[tokio::test]
async fn a_preview_of_another_profile_is_refused_before_any_connection() {
    let directory = tempfile::tempdir().unwrap();
    let (stuck, _own) = profile_at(&directory, "stuck.db");
    let (_other, preview_of_another) = profile_at(&directory, "other.db");
    let connector = OneNode::answering(vec![]);

    let error = exit_over(
        &connector,
        &stuck,
        GateResult::PasswordVerified,
        preview_of_another,
    )
    .await
    .err()
    .unwrap();

    assert!(
        matches!(error, RecoveryError::PreviewForAnotherProfile),
        "{error}"
    );
    assert_eq!(connector.connections(), 0);
    assert!(stuck.exists(), "the profile is kept");
}

#[tokio::test]
async fn a_profile_with_no_publication_in_progress_is_not_stuck_and_no_connection_is_made() {
    let directory = tempfile::tempdir().unwrap();
    let (path, own_preview) = profile_at(&directory, "fresh.db");
    let connector = OneNode::answering(vec![]);

    let preview_error = candidate()
        .await
        .preview_stuck_publication(&path, PASSWORD)
        .err()
        .unwrap();
    let exit_error = exit_over(&connector, &path, GateResult::PasswordVerified, own_preview)
        .await
        .err()
        .unwrap();

    assert!(
        matches!(preview_error, RecoveryError::PublicationNotStuck),
        "{preview_error}"
    );
    assert!(
        matches!(exit_error, RecoveryError::PublicationNotStuck),
        "{exit_error}"
    );
    assert_eq!(
        connector.connections(),
        0,
        "the state is read before a node"
    );
    assert!(path.exists(), "the profile is kept");
}

#[tokio::test]
async fn a_preview_older_than_the_data_is_refused_and_signs_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, preview) = profile_at(&directory, "grown.db");
    {
        // A mailbox registered after the user read the preview: data the preview
        // did not show.
        let profile = Profile::open_or_create(&path, PASSWORD, SEED.as_bytes()).unwrap();
        let network = network_ids(&[b"public".to_vec()]).unwrap().remove(0);
        profile.create(&network, &TestClock).unwrap();
    }
    let connector = OneNode::answering(vec![]);

    let error = exit_over(&connector, &path, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();

    assert!(
        matches!(error, RecoveryError::PreviewOlderThanTheData),
        "{error}"
    );
    assert_eq!(connector.connections(), 0);
    assert!(path.exists(), "the profile is kept");
}
