// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue of a device on the real wire (ADR 0021 section 2.7): a blob is
//! left in the queue of a contact's device with a ticket and read back by the
//! device that owns the queue, against the real `pigeon-node` binary. The seed,
//! the records, the profile (Argon2id at the test cost of ADR 0002 section 2.3,
//! as in the whole `node_wire` binary), the device key, the proofs and the node's
//! checks are the real ones; nothing is a stand-in.
//!
//! Every test starts a node of its own: the limiter of the node counts tickets
//! per source prefix, and every connection of a test comes from the loopback
//! address, so a node shared by two tests would carry the first one's tickets
//! into the second.
//!
//! The limits these tests rely on are the defaults of the node (`--max-total-bytes`
//! 1 GiB): an intro budget of 64 MiB, a queue of at most 1 MiB, and, with
//! `--intro-prefix-queue-divisor` 4, 256 KiB of one source prefix in one queue.
//! A node that cannot hold those would not start (`--intro-budget-bytes` has a
//! 16 MiB floor), so a change of the defaults shows here first.

use crate::support::ids::sdk_device;
use crate::support::ids::{lower_list, sdk_account};
use std::{path::PathBuf, time::Duration};

use pigeon_core::account::Account;
use pigeon_crypto::{
    clock::timeout,
    device::DeviceId,
    identity_records::device_list::{RemoteDevice, VerifiedDeviceList},
    mailbox_proof::MailboxProofError,
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::libp2p_node::{ClassN, Libp2pNode};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    Profile, PublishRequest,
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector as _, IntroNode as _, IntroSigner, NoticeEvent, NotifyError,
        OwnIntroQueue,
    },
};

use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "intro queue test password";
/// The seed of an account that is never published.
const STRANGER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();
/// One byte more than the smallest bucket, the smallest blob a node stores.
const SMALLEST_STORED_BLOB: usize = 4 * 1024 + 1;
/// The largest blob a node takes (`MAX_BLOB_BYTES`).
const LARGEST_BLOB: usize = 256 * 1024;

fn denied() -> TransportError {
    TransportError::Rejected(ErrorCode::Denied)
}

fn blob(len: usize, fill: u8) -> Vec<u8> {
    vec![fill; len]
}

/// The device that owns an intro queue: the first device of an account,
/// created and published the way F01 does, then reopened from its profile file.
/// It is the custodian the node answers for (it published one-time prekeys).
struct Receiver {
    seed: String,
    profile: Profile,
    list: VerifiedDeviceList,
    _directory: tempfile::TempDir,
}

impl Receiver {
    async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let seed = seed.canonical;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("receiver.db");
        let mut identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 5,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_or_create_in(
            &path,
            PASSWORD.as_bytes(),
            seed.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let account =
            Account::from_seed_bytes(seed.as_bytes(), RegistrationId::generate()).unwrap();
        let records = profile
            .published_records(&sdk_account(&account))
            .unwrap()
            .unwrap();
        Self {
            list: lower_list(records.kept_list(), account.keys().unwrap()),
            seed,
            profile,
            _directory: directory,
        }
    }

    /// The device as a sender holds it: the active holder of device id 1 in
    /// the verified list.
    fn remote(&self) -> RemoteDevice {
        self.list.active_device(DeviceId::new(1).unwrap()).unwrap()
    }

    /// A second profile of the same account, on a fresh file: the same seed, a
    /// device key of its own.
    fn restored_elsewhere(&self) -> (tempfile::TempDir, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_in(
            &directory.path().join("restored.db"),
            PASSWORD.as_bytes(),
            self.seed.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        (directory, profile)
    }
}

/// One send on a connection of its own, the way a first message goes, by a
/// sender with no profile under test (its permit is that of a vault that is no
/// profile).
async fn send(address: &str, device: &RemoteDevice, blob: Vec<u8>) -> Result<(), IntroSendError> {
    let sender = crate::support::TestSender::new();
    let mut node = crate::support::connect_outbound(address).await.unwrap();
    node.send_intro(device, blob, sender.permit()).await
}

/// One read on a connection of its own, by `profile` with its own queue.
async fn read(address: &str, profile: &Profile) -> Result<Vec<Vec<u8>>, TransportError> {
    read_signed(address, profile, profile.intro_signer_for_test().unwrap()).await
}

/// As [`read`], with a signer made earlier: a device that is removed after it
/// made its signer reaches the node with a proof the node must refuse.
async fn read_signed(
    address: &str,
    profile: &Profile,
    signer: IntroSigner<'_>,
) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut node = crate::support::connect_outbound(address).await.unwrap();
    node.read_own_intro(&OwnIntroQueue::of(profile), signer)
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_put_to_a_verified_device_is_returned_by_its_own_read() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA1);

    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    let read = read(&address, &receiver.profile).await;

    assert_eq!(read, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_the_own_intro_queue_twice_returns_the_blob_twice() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA2);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();

    let first = read(&address, &receiver.profile).await;
    let second = read(&address, &receiver.profile).await;

    assert_eq!(first, Ok(vec![sent.clone()]));
    assert_eq!(second, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_proved_by_another_key_for_the_same_device_id_is_denied() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA3);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    // Positive control: the right key reads the blob, so the refusal below is
    // the key and nothing else.
    assert_eq!(read(&address, &receiver.profile).await, Ok(vec![sent]));
    let (_directory, restored) = receiver.restored_elsewhere();
    // Preconditions of the case: the same account and device id 1 (the first
    // device of a seed), and a device key the node never listed.
    assert_eq!(
        receiver.profile.device_id(),
        sdk_device(DeviceId::new(1).unwrap())
    );
    assert_eq!(restored.device_id(), sdk_device(DeviceId::new(1).unwrap()));
    assert_ne!(
        restored.device_public_key().unwrap().serialize(),
        receiver.profile.device_public_key().unwrap().serialize()
    );

    let result = read(&address, &restored).await;

    assert_eq!(result, Err(denied()));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_by_a_revoked_key_is_denied() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA4);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    assert_eq!(read(&address, &receiver.profile).await, Ok(vec![sent]));
    // Made while the device is still listed; the revocation below does not reach it.
    let signer = receiver.profile.intro_signer_for_test().unwrap();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &address)
            .await
            .unwrap(),
    );
    let authorization = receiver.profile.authorize(PASSWORD.as_bytes()).unwrap();
    receiver
        .profile
        .publish_own_key_revocation(authorization, &mut directory)
        .await
        .unwrap();

    let result = read_signed(&address, &receiver.profile, signer).await;

    assert_eq!(result, Err(denied()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sixth_intro_to_one_device_within_the_burst_is_a_ticket_refusal() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let device = receiver.remote();

    // The burst of one requester for one device is 5 (`--intro-requester-burst`).
    for fill in 0..5 {
        send(&address, &device, blob(5000, fill)).await.unwrap();
    }
    let sixth = send(&address, &device, blob(5000, 5)).await;

    assert_eq!(sixth, Err(IntroSendError::TicketRefused));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_largest_intro_blob_from_one_prefix_to_one_queue_is_queue_full() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let device = receiver.remote();

    // At the defaults, one source prefix may hold 1/4 of a 1 MiB queue: exactly
    // one blob of 256 KiB.
    let first = send(&address, &device, blob(LARGEST_BLOB, 1)).await;
    let second = send(&address, &device, blob(LARGEST_BLOB, 2)).await;

    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(IntroSendError::QueueFull));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_blob_of_exactly_4_kib_is_refused_before_a_ticket_is_taken() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let device = receiver.remote();

    let refused = send(&address, &device, blob(4 * 1024, 0)).await;

    assert_eq!(refused, Err(IntroSendError::BlobSizeRefused));
    // The burst is 5 tickets. If the refused blob had taken one, the fifth
    // good send would find none.
    for fill in 0..5 {
        send(&address, &device, blob(SMALLEST_STORED_BLOB, fill))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_blob_of_4_kib_plus_one_is_stored() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(SMALLEST_STORED_BLOB, 0xA7);

    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    let read = read(&address, &receiver.profile).await;

    assert_eq!(read, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_blob_over_the_largest_blob_is_refused_before_a_ticket_is_taken() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let device = receiver.remote();

    let refused = send(&address, &device, blob(LARGEST_BLOB + 1, 0)).await;

    assert_eq!(refused, Err(IntroSendError::BlobSizeRefused));
    for fill in 0..5 {
        send(&address, &device, blob(SMALLEST_STORED_BLOB, fill))
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_before_the_device_is_served_is_denied() {
    let (_node, address) = NodeProcess::identities();
    let directory = tempfile::tempdir().unwrap();
    let unpublished = Profile::open_or_create_in(
        &directory.path().join("unpublished.db"),
        PASSWORD.as_bytes(),
        STRANGER_SEED,
        &support::test_cost_environment(),
    )
    .unwrap();

    let result = read(&address, &unpublished).await;

    assert_eq!(result, Err(denied()));
}

#[test]
fn an_own_intro_queue_carries_the_account_and_device_id_of_its_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path: PathBuf = directory.path().join("second.db");
    let second = DeviceId::new(2).unwrap();
    let profile = Profile::open_or_create_as_device_in(
        &path,
        PASSWORD.as_bytes(),
        STRANGER_SEED,
        sdk_device(second),
        &support::test_cost_environment(),
    )
    .unwrap();
    let account = Account::from_seed_bytes(STRANGER_SEED, RegistrationId::generate()).unwrap();

    let queue = OwnIntroQueue::of(&profile);

    assert_eq!(queue.device_id(), second);
    assert_eq!(*queue.account_id(), account.account_id().unwrap());
}

/// One subscribe to the notify stream of the own intro queue of `profile`, on a connection of
/// its own that stays open with the stream.
async fn subscribe(
    address: &str,
    profile: &Profile,
) -> (Libp2pNode<ClassN>, Result<(), NotifyError>) {
    let mut node = crate::support::connect_outbound(address).await.unwrap();
    let result = node
        .subscribe_intro(
            &OwnIntroQueue::of(profile),
            profile.intro_signer_for_test().unwrap(),
        )
        .await;
    (node, result)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_put_to_a_device_with_a_stream_up_is_a_notice() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    let (mut stream, subscribed) = subscribe(&address, &receiver.profile).await;
    subscribed.unwrap();

    send(&address, &receiver.remote(), blob(5000, 0xB1))
        .await
        .unwrap();
    let event = timeout(
        &TokioTimer,
        Duration::from_secs(20),
        stream.next_intro_notice(),
    )
    .await;

    assert_eq!(event, Ok(NoticeEvent::Notice));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_subscribe_proved_by_another_key_for_the_same_device_id_is_denied() {
    let (_node, address) = NodeProcess::identities();
    let receiver = Receiver::published_at(&address).await;
    // Positive control: the right key subscribes, so the refusal below is the key.
    assert_eq!(subscribe(&address, &receiver.profile).await.1, Ok(()));
    let (_directory, restored) = receiver.restored_elsewhere();

    let (_node_connection, result) = subscribe(&address, &restored).await;

    assert_eq!(result, Err(NotifyError::Denied));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_subscribe_signed_for_another_queue_is_refused_before_it_is_written() {
    let (_node, address) = NodeProcess::identities();
    let (receiver, other) = (
        Receiver::published_at(&address).await,
        Receiver::published_at(&address).await,
    );
    let mut node = crate::support::connect_outbound(&address).await.unwrap();

    let result = node
        .subscribe_intro(
            &OwnIntroQueue::of(&other.profile),
            receiver.profile.intro_signer_for_test().unwrap(),
        )
        .await;

    assert_eq!(
        result,
        Err(NotifyError::Failed(TransportError::Proof(
            MailboxProofError::Internal
        )))
    );
    assert_eq!(
        node.next_intro_notice().await,
        NoticeEvent::Ended,
        "no stream was left behind"
    );
}
