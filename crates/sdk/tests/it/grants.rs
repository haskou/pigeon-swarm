// SPDX-License-Identifier: AGPL-3.0-only
//! Write grants between two contacts, against the real `pigeon-node` binary
//! over TCP on the loopback address (card PS-502; ADR 0021 section 2.5; holder
//! SL-HOLD-PS502, amendment r2 D1). Two real accounts made the way F01 makes
//! them (a seed shown and confirmed, a profile with Argon2id at its production
//! cost, the records, the bundle and the one-time prekeys published to the
//! node), reopened with the password alone. Every blob is sealed by
//! `Profile::seal_for_device` or the grant-only seal from what the node serves
//! and opened by `ProfileInbox::open_or_link`.
//!
//! The blobs go from one profile to the other in memory: no write key is
//! handed over, the grant travels inside the messages. The `Put` with a
//! received grant is PS-503's (with PS-438).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{path::Path, sync::Arc};

use pigeon_crypto::{account::AccountId, device::DeviceId};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    Confirmation, DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Profile,
    PublishRequest, SEED_GROUP_LEN, SizeClass, begin_identity,
    directory::DirectoryClient,
    port::{DirectoryConnector, DirectoryNode},
};

use crate::support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "grants test password";

pub(crate) fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes the records of new identities of the network `public`.
pub(crate) fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ]);
    let address = node.address();
    (node, address)
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// One account's first device, a contact of the other: its profile and the
/// handle the SDK takes.
pub(crate) struct Contact {
    pub(crate) profile: Profile,
    handle: DeviceAccount,
    pub(crate) account_id: AccountId,
    pub(crate) device: DeviceId,
    _directory: tempfile::TempDir,
}

impl Contact {
    /// A new account created and published at `address` the way F01 does,
    /// then reopened with its password alone, with a mailbox in `public`.
    pub(crate) async fn published_at(address: &str) -> Self {
        let mut pending = begin_identity().unwrap();
        let group = pending.confirmation_group();
        let answer = pending
            .expose_for_display(|text| {
                text[group * SEED_GROUP_LEN..(group + 1) * SEED_GROUP_LEN].to_owned()
            })
            .unwrap();
        let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
            panic!("the asked group was refused");
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed.open_profile(&path, PASSWORD.as_bytes()).unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        Self::reopened(&path, directory)
    }

    fn reopened(path: &Path, directory: tempfile::TempDir) -> Self {
        let profile = Profile::open(path, PASSWORD.as_bytes()).unwrap();
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        let device = profile.device_id();
        profile.create(&network(), &SystemClock).unwrap();
        Self {
            profile,
            handle,
            account_id,
            device,
            _directory: directory,
        }
    }

    /// The grants this account holds, one per sender device and network.
    fn held_grants(&self) -> usize {
        self.profile.received_grants().unwrap().len()
    }

    /// Seals `text` for `to`'s device, from what `directory` serves.
    async fn seal_text<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        to: &Self,
        text: &[u8],
    ) -> Vec<u8> {
        self.profile
            .seal_for_device(
                &self.handle,
                directory,
                &to.account_id,
                to.device,
                text,
                &network(),
                SizeClass::MailboxPut,
                Arc::new(SystemClock),
            )
            .await
            .unwrap()
    }

    /// What this device reads from `blob` through its profile inbox, the
    /// linking handler first.
    async fn open(&self, blob: &[u8]) -> InboxOutcome {
        self.profile
            .inbox(Arc::new(SystemClock))
            .open_or_link(&self.handle, blob)
            .await
            .unwrap()
    }

    /// The text of `blob`, which must be a message, its sender confirmed or not.
    async fn text_of(&self, blob: &[u8]) -> Vec<u8> {
        match self.open(blob).await {
            InboxOutcome::Message(text) | InboxOutcome::UnconfirmedMessage(text) => text.to_vec(),
            InboxOutcome::Control => panic!("a message was expected, a control message arrived"),
            InboxOutcome::Linking(_) => panic!("a message was expected, the linking took it"),
        }
    }
}

#[tokio::test]
async fn an_inline_grant_on_a_send_ready_session_is_stored_by_the_receiver() {
    let (_node, address) = node();
    let alice = Contact::published_at(&address).await;
    let bob = Contact::published_at(&address).await;
    alice.profile.add_correspondent(&bob.account_id).unwrap();
    bob.profile.add_correspondent(&alice.account_id).unwrap();
    let mut directory = directory_of(&address).await;

    // Alice's first message carries her grant; Bob's record is `0x01`, so the
    // grant is stripped and not stored (R2).
    let first = alice.seal_text(&mut directory, &bob, b"hello bob").await;
    assert_eq!(bob.text_of(&first).await, b"hello bob");
    assert_eq!(bob.held_grants(), 0);

    // Bob's reply confirms his record from the list the node serves (R3) and
    // carries his grant; Alice opens it on her `0x02` record and stores it.
    let reply = bob.seal_text(&mut directory, &alice, b"hello alice").await;
    assert_eq!(alice.text_of(&reply).await, b"hello alice");
    assert_eq!(alice.held_grants(), 1);

    // The other way: Alice's next message carries her grant again, and Bob,
    // now `0x02`, stores it.
    let again = alice.seal_text(&mut directory, &bob, b"bob again").await;
    assert_eq!(bob.text_of(&again).await, b"bob again");
    assert_eq!(bob.held_grants(), 1);
}

#[tokio::test]
async fn a_grant_only_message_on_a_send_ready_session_is_stored_and_yields_control() {
    let (_node, address) = node();
    let alice = Contact::published_at(&address).await;
    let bob = Contact::published_at(&address).await;
    let mut directory = directory_of(&address).await;
    let first = alice.seal_text(&mut directory, &bob, b"a request").await;
    assert_eq!(bob.text_of(&first).await, b"a request");

    // Bob accepts Alice: a grant-only message for her one active device.
    let sealed = bob
        .profile
        .accept_correspondent(
            &bob.handle,
            &mut directory,
            &alice.account_id,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await
        .unwrap();

    assert_eq!(sealed.len(), 1);
    let (device_id, control) = &sealed[0];
    assert_eq!(*device_id, alice.device);
    let control = control.as_ref().unwrap();
    assert!(matches!(alice.open(control).await, InboxOutcome::Control));
    assert_eq!(alice.held_grants(), 1);
}
