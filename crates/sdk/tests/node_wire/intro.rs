// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue of a device on the real wire (card PS-996; ADR 0021 section
//! 2.7): a blob is left in the queue of a contact's device with a ticket and
//! read back by the device that owns the queue, against the real
//! `pigeon-node` binary. The seed, the records, the profile (Argon2id at its
//! production cost), the device key, the proofs and the node's checks are the
//! real ones; nothing is a stand-in.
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

use std::path::PathBuf;

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId,
    identity_records::device_list::{RemoteDevice, VerifiedDeviceList},
    registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    Confirmation, Libp2pConnector, Profile, PublishRequest, SEED_GROUP_LEN, begin_identity,
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    libp2p_node::{ClassN, Libp2pNode},
    port::{DirectoryConnector as _, IntroNode as _, OwnIntroQueue},
};

use crate::support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "intro queue test password";
/// The seed of an account that is never published.
const STRANGER_SEED: &str = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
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

/// A node that takes the records of a new identity and serves the network.
fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ]);
    let address = node.address();
    (node, address)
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
        let mut pending = begin_identity().unwrap();
        let group = pending.confirmation_group();
        let (answer, seed) = pending
            .expose_for_display(|text| {
                (
                    text[group * SEED_GROUP_LEN..(group + 1) * SEED_GROUP_LEN].to_owned(),
                    text.to_owned(),
                )
            })
            .unwrap();
        let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
            panic!("the asked group was refused");
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("receiver.db");
        let identity = confirmed.open_profile(&path, PASSWORD.as_bytes()).unwrap();
        identity
            .publish(
                &Libp2pConnector,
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
        let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), seed.as_bytes()).unwrap();
        let account =
            Account::from_seed_bytes(seed.as_bytes(), RegistrationId::generate()).unwrap();
        let records = profile
            .published_records(&account.account_id().unwrap())
            .unwrap()
            .unwrap();
        Self {
            seed,
            list: records.device_list().clone(),
            profile,
            _directory: directory,
        }
    }

    /// The device as a sender holds it: the active holder of device id 1 in
    /// the verified list.
    fn remote(&self) -> RemoteDevice {
        self.list.active_device(DeviceId::new(1).unwrap()).unwrap()
    }

    fn own(&self) -> OwnIntroQueue<'_> {
        OwnIntroQueue::of(&self.profile)
    }

    /// A second profile of the same account, on a fresh file: the same seed, a
    /// device key of its own.
    fn restored_elsewhere(&self) -> (tempfile::TempDir, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create(
            &directory.path().join("restored.db"),
            PASSWORD.as_bytes(),
            self.seed.as_bytes(),
        )
        .unwrap();
        (directory, profile)
    }
}

/// One send on a connection of its own, the way a first message goes, by a
/// sender with no profile under test (its permit is that of a vault that is no
/// profile, holder SL-HOLD-PS1114 B1a).
async fn send(address: &str, device: &RemoteDevice, blob: Vec<u8>) -> Result<(), IntroSendError> {
    let sender = crate::support::TestSender::new();
    let mut node = Libp2pNode::<ClassN>::connect(address).await.unwrap();
    node.send_intro(device, blob, sender.permit()).await
}

/// One read on a connection of its own. The queue is the profile's own; the
/// permit is that of a vault that is no profile (holder SL-HOLD-PS1114 B1a):
/// these tests prove the wire, not the removed state.
async fn read(address: &str, own: &OwnIntroQueue<'_>) -> Result<Vec<Vec<u8>>, TransportError> {
    let sender = crate::support::TestSender::new();
    let mut node = Libp2pNode::<ClassN>::connect(address).await.unwrap();
    node.read_own_intro(own, sender.permit()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_put_to_a_verified_device_is_returned_by_its_own_read() {
    let (_node, address) = node();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA1);

    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    let read = read(&address, &receiver.own()).await;

    assert_eq!(read, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_the_own_intro_queue_twice_returns_the_blob_twice() {
    let (_node, address) = node();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA2);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();

    let first = read(&address, &receiver.own()).await;
    let second = read(&address, &receiver.own()).await;

    assert_eq!(first, Ok(vec![sent.clone()]));
    assert_eq!(second, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_proved_by_another_key_for_the_same_device_id_is_denied() {
    let (_node, address) = node();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA3);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    // Positive control: the right key reads the blob, so the refusal below is
    // the key and nothing else.
    assert_eq!(read(&address, &receiver.own()).await, Ok(vec![sent]));
    let (_directory, restored) = receiver.restored_elsewhere();
    // Preconditions of the case: the same account and device id 1 (the first
    // device of a seed), and a device key the node never listed.
    assert_eq!(receiver.profile.device_id(), DeviceId::new(1).unwrap());
    assert_eq!(restored.device_id(), DeviceId::new(1).unwrap());
    assert_ne!(
        restored
            .device()
            .auth_key()
            .public_key()
            .unwrap()
            .serialize(),
        receiver
            .profile
            .device()
            .auth_key()
            .public_key()
            .unwrap()
            .serialize()
    );

    let result = read(&address, &OwnIntroQueue::of(&restored)).await;

    assert_eq!(result, Err(denied()));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_read_by_a_revoked_key_is_denied() {
    let (_node, address) = node();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(5000, 0xA4);
    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    assert_eq!(read(&address, &receiver.own()).await, Ok(vec![sent]));
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(&address).await.unwrap());
    let authorization = receiver.profile.authorize(PASSWORD.as_bytes()).unwrap();
    receiver
        .profile
        .publish_own_key_revocation(authorization, &mut directory)
        .await
        .unwrap();

    let result = read(&address, &receiver.own()).await;

    assert_eq!(result, Err(denied()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sixth_intro_to_one_device_within_the_burst_is_a_ticket_refusal() {
    let (_node, address) = node();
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
    let (_node, address) = node();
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
    let (_node, address) = node();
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
    let (_node, address) = node();
    let receiver = Receiver::published_at(&address).await;
    let sent = blob(SMALLEST_STORED_BLOB, 0xA7);

    send(&address, &receiver.remote(), sent.clone())
        .await
        .unwrap();
    let read = read(&address, &receiver.own()).await;

    assert_eq!(read, Ok(vec![sent]));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_blob_over_the_largest_blob_is_refused_before_a_ticket_is_taken() {
    let (_node, address) = node();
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
    let (_node, address) = node();
    let directory = tempfile::tempdir().unwrap();
    let unpublished = Profile::open_or_create(
        &directory.path().join("unpublished.db"),
        PASSWORD.as_bytes(),
        STRANGER_SEED.as_bytes(),
    )
    .unwrap();

    let result = read(&address, &OwnIntroQueue::of(&unpublished)).await;

    assert_eq!(result, Err(denied()));
}

#[test]
fn an_own_intro_queue_carries_the_account_and_device_id_of_its_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path: PathBuf = directory.path().join("second.db");
    let second = DeviceId::new(2).unwrap();
    let profile = Profile::open_or_create_as_device(
        &path,
        PASSWORD.as_bytes(),
        STRANGER_SEED.as_bytes(),
        second,
    )
    .unwrap();
    let account =
        Account::from_seed_bytes(STRANGER_SEED.as_bytes(), RegistrationId::generate()).unwrap();

    let queue = OwnIntroQueue::of(&profile);

    assert_eq!(queue.device_id(), second);
    assert_eq!(*queue.account_id(), account.account_id().unwrap());
}
