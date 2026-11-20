// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step against the real `pigeon-node` binary over TCP on the
//! loopback address (spec section 4.5.7, "The account's own remaining devices",
//! row W9 of section 3.2.1; spec section 4.5.5, own-device keep rule). Two
//! devices of one account made the way F06 makes them: the existing device E (a
//! new account published as F01 does) and the linked device N (the invitation,
//! the provisioning through the node's intro queue, the reply, `DeviceList` v2,
//! the activation). E then runs the sibling step with the grant of its mailbox
//! at the next registration version; N reads its intro queue and keeps it, and
//! the node holds no `Put` in N's mailbox.
//!
//! The linking helpers are the ones of `linking_support.rs`, shared with
//! `linked_correspondents.rs` and `sibling_rotation.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_crypto::{account::AccountId, write_grant::WriteGrant};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles, Profile,
    PublishRequest, messenger::MIN_RECEIVE_POLL_INTERVAL,
};

use crate::linking_support::{self, Carried, ExistingDevice, blobs_of};
use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test node serves to one connection
/// (the limit is raised for the same reason as in `linked_correspondents.rs`).
const REQUESTS_PER_SECOND: &str = "200";
const PASSWORD: &str = "sibling grant test password";
const NEW_DEVICE_PASSWORD: &str = "sibling grant new device password";
/// How long the linked device waits for the blob in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes mailboxes and the records of new identities of the network
/// `public`.
fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
        "--requests-per-second",
        REQUESTS_PER_SECOND,
        "--request-burst",
        REQUESTS_PER_SECOND,
    ]);
    let address = node.address();
    (node, address)
}

/// The existing device: a new account created and published at `address` the
/// way F01 does, then reopened with its password alone, with a mailbox in
/// `public`.
struct Existing {
    profile: Profile,
    handle: DeviceAccount,
    account_id: AccountId,
    _directory: tempfile::TempDir,
}

impl Existing {
    async fn published_at(address: &str) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), support::test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &pigeon_platform::clock::SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        profile.create(&network(), &SystemClock).unwrap();
        Self {
            profile,
            handle,
            account_id,
            _directory: directory,
        }
    }
}

impl Existing {
    /// The borrowed parts of this device that the linking helpers take.
    fn for_linking(&self) -> ExistingDevice<'_> {
        ExistingDevice {
            profile: &self.profile,
            handle: &self.handle,
            account_id: &self.account_id,
            password: PASSWORD,
        }
    }
}

/// Links a new device to `existing` through the node at `address` (the helper
/// of `linking_support.rs`), which holds no correspondent to carry.
async fn link_new_device(existing: &Existing, address: &str, folder: &Path) -> PathBuf {
    linking_support::link_new_device(
        &existing.for_linking(),
        (address, folder),
        NEW_DEVICE_PASSWORD,
        Carried::none(),
    )
    .await
}

/// Spec section 4.5.7 (Q13) and section 4.5.5: after a rotation the owner
/// device leaves the new grant in the intro queue of its sibling, never in the
/// sibling's mailbox, and the sibling reads it and keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotating_device_hands_its_new_grant_to_a_linked_sibling_through_the_intro_queue() {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path()).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    // N opens its inbox: its mailbox in `public` is registered at the node.
    let sibling = Messenger::new(Libp2pConnector, &linked, Arc::new(SystemClock)).unwrap();
    let mut sibling_inbox = sibling.publish_inbox(&network(), &roles).await.unwrap();
    let sibling_mailbox = linked.load(&network()).unwrap().expect("a mailbox");

    // E rotated: its mailbox is at the next registration version.
    let mailbox = existing
        .profile
        .load(&network())
        .unwrap()
        .expect("a mailbox");
    let next_version = mailbox.registration_version() + 1;
    let grant = WriteGrant::new(
        network(),
        mailbox.mailbox_id(),
        mailbox.write_key(),
        next_version,
    );
    let report = existing
        .profile
        .send_sibling_grants(
            &existing.handle,
            &Libp2pConnector,
            &[address.as_str()],
            &grant,
            Arc::new(SystemClock),
        )
        .await
        .unwrap();

    assert_eq!((report.sent(), report.pending()), (1, 0), "one sibling");
    assert!(
        blobs_of(&address, &sibling_mailbox).await.is_empty(),
        "the node holds no Put in the mailbox of the sibling"
    );
    let outcome = sibling_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the sibling reads a control message from its intro queue"
    );
    let held = linked.received_grants().unwrap();
    assert_eq!(held.len(), 1, "the sibling keeps one grant");
    assert_eq!(held[0].network_id(), &network());
    let kept = held[0].received_grant().expect("a received grant");
    assert_eq!(*kept.mailbox_id(), mailbox.mailbox_id());
    assert_eq!(kept.registration_version(), next_version);
}
