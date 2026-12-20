// SPDX-License-Identifier: AGPL-3.0-only
//! Counterexamples to flow F07 (spec sections 4.5.7 and 7.3;
//! rows D21 and G12 of section 3.2.1; §4.9.4): what the node does with the
//! keys of a revoked device in the shapes `f07_revoke_device.rs` does not try.
//! Each test names its shape and the wrong node it catches:
//!
//! - two rotations in a row: a node that refuses only the key of the version
//!   just superseded still takes the key of an older one, which a device
//!   revoked before the first rotation holds;
//! - a revoking list that reaches the node below the version it holds: a node
//!   that applies D21 only to a list it stores keeps serving the revoked
//!   device, though D21 holds "whatever its version";
//! - a later list that lists the revoked key active again (the `CONFLICT` list
//!   of §4.9.4): a node that takes it readmits the device;
//! - a `CONFLICT` list that also revokes a new key: a node that drops a
//!   refused list whole keeps serving the device it revokes;
//! - a later list that keeps the tombstone: a node that applies D21 only to
//!   the list whose change revoked the key readmits the device at the next
//!   version.
//!
//! The node's view is read the way a holder of the revoked keys would ask: a
//! `Put` signed by a write key, and an intro read and a prekey batch signed by
//! the device key of the second device (flow F07, attacker actions (a) and
//! (e)). Everything is real: the `pigeon-node` binary on the loopback address,
//! seeds, records, signatures and `SQLCipher` profiles at the test cost.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::bundle_wire::BundleDirectory;
use crate::support::ids::{lower_device, lower_key, sdk_device};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    registration::{PublicationRoom, draw_one_time_prekeys, sign_drawn_one_time_prekeys},
};
use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet,
    mailbox_write_key::MailboxWriteKey, prekeys::PrivatePrekeys, registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;
use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::ErrorCode};
use pigeon_sdk::RecordKind;
use pigeon_sdk::{
    Messenger, NodeRoles, Profile, PublishRequest,
    directory::DirectoryClient,
    error::TransportError,
    port::{DirectoryConnector, IntroNode as _, NodeConnector, OutboundNode as _, OwnIntroQueue},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::support::contact::Contact;
use crate::support::{
    self,
    displayed_seed::confirm_new_identity,
    networks::{lower_network, network},
    node_process::NodeProcess,
};

const PASSWORD: &str = "revoked device at the node test password";
/// The size of the blob a probe puts: one bucket of a mailbox blob.
const BLOB_BYTES: usize = 4096;
/// The one-time prekeys a batch carries.
const PREKEYS: usize = 3;

/// How the node answered a probe.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Accepted,
    Denied,
    DeviceNotActive,
    Other(String),
}

fn answer_of<T>(result: Result<T, TransportError>) -> Answer {
    match result {
        Ok(_) => Answer::Accepted,
        Err(TransportError::Rejected(ErrorCode::Denied)) => Answer::Denied,
        Err(TransportError::DirectoryRefused {
            code: DirectoryErrorCode::DeviceNotActive,
            ..
        }) => Answer::DeviceNotActive,
        Err(other) => Answer::Other(other.to_string()),
    }
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(
        crate::support::connector()
            .connect_directory(address)
            .await
            .unwrap(),
    )
}

/// A `Put` into `mailbox` at `address`, signed with `key`, by a sender that is
/// no profile: what a holder of that key can do at the node.
async fn put_with(address: &str, mailbox: &MailboxId, key: &MailboxWriteKey) -> Answer {
    let sender = support::TestSender::new();
    let mut node = crate::support::connector()
        .connect_outbound(address)
        .await
        .unwrap();
    let mut blob = vec![0_u8; BLOB_BYTES];
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .to_be_bytes();
    blob[..stamp.len()].copy_from_slice(&stamp);
    answer_of(
        node.put(
            mailbox,
            blob,
            key,
            support::now_ms(),
            sender.permit().into(),
        )
        .await,
    )
}

fn mailbox_of(profile: &Profile) -> OwnMailbox {
    profile.mailbox_for_test(&network()).unwrap().unwrap()
}

fn fresh_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

/// An account published at a real node the way F01 does, and its second
/// device `B`: a real profile of the same seed under its own id, with the
/// prekey material it signs batches with. The test signs each list of the
/// account itself, so it can play every list the spec rows name.
struct Household {
    address: String,
    account: Account,
    key_a: DeviceAuthPublicKey,
    id_a: DeviceId,
    second: Profile,
    second_account: Account,
    second_prekeys: PrivatePrekeys,
    prekey_sequence: u64,
    key_b: DeviceAuthPublicKey,
    id_b: DeviceId,
    _first: Profile,
    _folder: tempfile::TempDir,
    _node: NodeProcess,
}

impl Household {
    /// The account at version 1 (the first device alone), then version 2
    /// listing `B`, and `B` the device whose intro queue the node keeps (it
    /// published a prekey batch there). The control every refusal below is
    /// read against is that `B` then reads its intro queue.
    async fn with_second_listed() -> Self {
        let (node, address) = NodeProcess::identities_and_mailboxes();
        let (confirmed, texts) = confirm_new_identity();
        let folder = tempfile::tempdir().unwrap();
        let first_path = folder.path().join("first.db");
        let mut identity = confirmed
            .open_profile_in(
                &first_path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.clone(),
                    networks: vec![network().as_bytes().to_vec()],
                    one_time_prekeys: PREKEYS,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let environment = support::test_cost_environment();
        let first =
            Profile::open_existing_in(&first_path, PASSWORD.as_bytes(), &environment).unwrap();
        let id_a = first.device_id();
        let id_b = DeviceId::new(id_a.get() + 1).unwrap();
        let second = Profile::open_or_create_as_device_in(
            &folder.path().join("second.db"),
            PASSWORD.as_bytes(),
            texts.canonical.as_bytes(),
            sdk_device(id_b),
            &environment,
        )
        .unwrap();
        let seed = texts.canonical.as_bytes();
        let second_account = Account::for_device(
            crate::support::test_seed::from_provisioning(seed).unwrap(),
            id_b,
            RegistrationId::generate(),
        );
        let second_prekeys = support::first_records(
            &second_account,
            second.device_key_for_test(),
            vec![lower_network()],
            &SystemClock,
        )
        .private_prekeys;
        let mut household = Self {
            address,
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            key_a: lower_key(&first.device_public_key().unwrap()),
            id_a: lower_device(id_a),
            key_b: lower_key(&second.device_public_key().unwrap()),
            second,
            second_account,
            second_prekeys,
            prekey_sequence: 0,
            id_b,
            _first: first,
            _folder: folder,
            _node: node,
        };
        household.publish(2, &household.both()).await.unwrap();
        assert_eq!(
            household.second_publishes_prekeys().await,
            Answer::Accepted,
            "precondition: a listed device publishes a prekey batch"
        );
        assert_eq!(
            household.second_reads_intro().await,
            Answer::Accepted,
            "precondition: a listed device reads its intro queue"
        );
        household
    }

    /// The first device and `B`, both active.
    fn both(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices.add(self.id_a, self.key_a).unwrap();
        devices.add(self.id_b, self.key_b).unwrap();
        devices
    }

    /// [`Self::both`] with `B` revoked.
    fn revoking_second(&self) -> DeviceSet {
        let mut devices = self.both();
        devices.revoke(&self.key_b).unwrap();
        devices
    }

    /// An id no device of the household holds.
    fn third_id(&self) -> DeviceId {
        DeviceId::new(self.id_b.get() + 1).unwrap()
    }

    /// The node's answer to `devices` at `version`, signed by the account.
    async fn publish(&self, version: u64, devices: &DeviceSet) -> Result<u64, TransportError> {
        let sender = support::TestSender::new();
        let list = support::signed_device_list(&self.account, version, devices);
        directory_of(&self.address)
            .await
            .publish_record(RecordKind::DeviceList, list, sender.permit())
            .await
    }

    /// `B` reads its intro queue at the node, signed with its device key.
    async fn second_reads_intro(&self) -> Answer {
        let mut node = crate::support::connect_outbound(&self.address)
            .await
            .unwrap();
        answer_of(
            node.read_own_intro(
                &OwnIntroQueue::of(&self.second),
                self.second.intro_signer_for_test().unwrap(),
            )
            .await,
        )
    }

    /// `B` publishes a fresh one-time prekey batch at the node, signed with its
    /// device key.
    async fn second_publishes_prekeys(&mut self) -> Answer {
        let sender = support::TestSender::new();
        let mut directory = BundleDirectory::at(&self.address).await;
        self.prekey_sequence += 1;
        let room = PublicationRoom::check(self.second_prekeys.one_time_prekey_ids().len(), PREKEYS)
            .unwrap();
        let batch = sign_drawn_one_time_prekeys(
            &self
                .second_account
                .batch_signer(self.second.device_key_for_test())
                .unwrap(),
            &mut self.second_prekeys,
            &directory.node_peer_id(),
            self.prekey_sequence,
            draw_one_time_prekeys(room, &[], &|_| false).unwrap(),
        )
        .unwrap();
        answer_of(directory.publish_prekeys(batch, sender.permit()).await)
    }
}

/// Two rotations of one mailbox: once the node holds version 3 it refuses a
/// `Put` signed with the key of version 1 as well as with the key of version
/// 2 (a device revoked before each rotation holds one of them), and takes one
/// signed with the key of version 3.
#[tokio::test(flavor = "multi_thread")]
async fn once_the_node_holds_a_later_version_every_superseded_write_key_is_denied() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let owner = Contact::published_at(&address).await;
    let messenger = Messenger::new(
        crate::support::connector(),
        &owner.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    drop(messenger.publish_inbox(&network(), &roles).await.unwrap());
    let first = mailbox_of(&owner.profile);
    assert_eq!(
        put_with(&address, &first.mailbox_id(), first.write_key()).await,
        Answer::Accepted,
        "precondition: the node takes the key of version 1"
    );
    let mut versions = vec![first];
    for _ in 0..2 {
        let held = mailbox_of(&owner.profile);
        owner
            .profile
            .rotate_mailbox_for_test(&held, &SystemClock)
            .unwrap();
        drop(messenger.publish_inbox(&network(), &roles).await.unwrap());
        versions.push(mailbox_of(&owner.profile));
    }
    let numbers: Vec<u64> = versions
        .iter()
        .map(OwnMailbox::registration_version)
        .collect();
    assert_eq!(numbers, [1, 2, 3], "precondition: three versions");

    let mut answers = Vec::new();
    for version in &versions {
        answers.push(put_with(&address, &version.mailbox_id(), version.write_key()).await);
    }

    assert_eq!(
        answers,
        [Answer::Denied, Answer::Denied, Answer::Accepted],
        "only the key of the version the node holds is taken"
    );
}

/// Row D21, "whatever its version": the node already holds version 3 (a third
/// device was listed), and a list that revokes `B` arrives at version 2. The
/// node refuses the list as stale and still learns the revocation (spec
/// section 3.1, a stale list teaches its revocations): `B`'s intro read and
/// its prekey batch are refused from then on.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoking_list_the_node_refuses_as_stale_still_revokes_the_device() {
    let mut household = Household::with_second_listed().await;
    let mut three = household.both();
    three.add(household.third_id(), fresh_key()).unwrap();
    household.publish(3, &three).await.unwrap();
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Accepted,
        "precondition: B is active at version 3"
    );

    let refused = household.publish(2, &household.revoking_second()).await;

    assert!(
        matches!(
            refused,
            Err(TransportError::DirectoryRefused {
                code: DirectoryErrorCode::Stale,
                current: Some(3)
            })
        ),
        "the stale list is refused as stale at version 3: {refused:?}"
    );
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "the node learnt the revocation from the refused list"
    );
    assert_eq!(
        household.second_publishes_prekeys().await,
        Answer::DeviceNotActive,
        "the node takes no prekey batch from the revoked key"
    );
}

/// The `CONFLICT` list of §4.9.4: after the list that revokes `B`, a newer
/// list signed by the account lists `B` active again. The node refuses it,
/// and `B` stays refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_list_that_lists_the_revoked_key_active_again_does_not_readmit_it() {
    let household = Household::with_second_listed().await;
    household
        .publish(3, &household.revoking_second())
        .await
        .unwrap();
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "precondition: D21 at the revoking list"
    );

    let revived = household.publish(4, &household.both()).await;

    assert!(
        matches!(
            revived,
            Err(TransportError::DirectoryRefused {
                code: DirectoryErrorCode::Conflict,
                current: None
            })
        ),
        "the reviving list is refused as a conflict: {revived:?}"
    );
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "the revoked device stays refused"
    );
}

/// A `CONFLICT` list that revives a revoked third key and revokes `B`: the
/// node refuses the list and still learns the revocation of `B` (the
/// `ConflictLearned` outcome of the node's join), so `B`'s intro read is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_conflict_list_that_also_revokes_a_device_still_revokes_it() {
    let household = Household::with_second_listed().await;
    let third = fresh_key();
    let mut with_third = household.both();
    with_third.add(household.third_id(), third).unwrap();
    household.publish(3, &with_third).await.unwrap();
    let mut third_revoked = with_third.clone();
    third_revoked.revoke(&third).unwrap();
    household.publish(4, &third_revoked).await.unwrap();
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Accepted,
        "precondition: B is active at version 4"
    );
    let mut conflict = with_third;
    conflict.revoke(&household.key_b).unwrap();

    let refused = household.publish(5, &conflict).await;

    assert!(
        matches!(
            refused,
            Err(TransportError::DirectoryRefused {
                code: DirectoryErrorCode::Conflict,
                current: None
            })
        ),
        "the conflict list is refused as a conflict: {refused:?}"
    );
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "the node learnt the revocation from the conflict list"
    );
}

/// A later list that keeps the tombstone of `B` and adds a third device: the
/// node takes it, and `B` stays refused at that version too, not only at the
/// list whose change revoked it.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_list_that_keeps_the_tombstone_keeps_the_revoked_device_refused() {
    let household = Household::with_second_listed().await;
    let revoking = household.revoking_second();
    household.publish(3, &revoking).await.unwrap();
    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "precondition: D21 at the revoking list"
    );
    let mut later = revoking;
    later.add(household.third_id(), fresh_key()).unwrap();

    household.publish(4, &later).await.unwrap();

    assert_eq!(
        household.second_reads_intro().await,
        Answer::Denied,
        "the revoked device stays refused at version 4"
    );
}
