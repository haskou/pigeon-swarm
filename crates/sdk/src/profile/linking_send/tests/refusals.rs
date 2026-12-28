// SPDX-License-Identifier: AGPL-3.0-only
//! The fail-closed branches of `Profile::send_linking`: a part of the own
//! profile that cannot be read refuses the send, and nothing reaches the node
//! (spec section 3.2, step 2; ADR 0025 section 2.8.2). A real profile on a
//! `SQLCipher` file, real signed records and a real seal; the node is scripted
//! so the tests can read what was put and how many tickets were reserved.

use std::sync::Arc;

use pigeon_crypto::identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_store::{
    error::{MailboxError, StoreError},
    received_grants::SenderDeviceAddress,
};
use zeroize::Zeroizing;

use crate::{
    error::{SdkError, StoreCause},
    linking::{
        ConfirmedOffer, OwnProfilePart, ProvisioningReceipt, SendError,
        test_support::{
            Existing, NewDevice, SEED, ScriptedConnector, ScriptedNode, code_text, fresh_scalar,
            manual_clock, millis_now, node_address, received_write_grant_of,
        },
    },
    profile::{Profile, UserAuthorization, test_mailboxes::add_own_mailbox},
};

const NONCE: [u8; LINKING_NONCE_BYTES] = [8; LINKING_NONCE_BYTES];
/// The prefix of the records that hold the write key of an own mailbox.
const WRITE_KEY_PREFIX: &str = "mailbox.write-key.v1.";

/// An open profile of the account of `SEED` that is asked to send its account
/// to a new device whose offer the scripted node serves.
struct Scene {
    existing: Existing,
    code: Zeroizing<String>,
    connector: ScriptedConnector,
    profile: Profile,
    _profile_dir: tempfile::TempDir,
}

impl Scene {
    /// A profile that published its records (its own device listed) and holds
    /// its own mailbox in `public`: everything a send reads is there.
    fn ready() -> Self {
        let scene = Self::bare();
        scene.publish_records();
        add_own_mailbox(&scene.profile, b"public");
        scene
    }

    /// A profile that published nothing and holds no mailbox.
    fn bare() -> Self {
        let clock: Arc<ManualClock> = manual_clock();
        let mut existing = Existing::with_seed(SEED, clock.as_ref());
        let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
        let (address, peer) = node_address();
        let code = code_text(&address, &new.bundle, NONCE);
        let connector = ScriptedConnector::serving(&peer, &new.bundle);
        let (profile_dir, profile) = existing.take_profile();
        Self {
            existing,
            code,
            connector,
            profile,
            _profile_dir: profile_dir,
        }
    }

    /// Keeps the records of the account with the key of this profile listed at
    /// its device id, as a profile that published them holds them.
    fn publish_records(&self) {
        let list = self
            .existing
            .device_list_listing(self.profile.device_key_for_test(), 2);
        self.profile
            .keep_published_records(
                &self.existing.account.account_id().expect("account id"),
                &self.existing.identity_doc,
                &list,
            )
            .expect("records kept");
    }

    /// Makes the device of a [`Scene::bare`] profile a removed one: the profile
    /// keeps the first records of the account with its key listed, then
    /// observes a received list that revokes that key and lists another device.
    fn create_then_remove_this_device(&self) {
        let account_id = self.existing.account.account_id().expect("account id");
        let own_key = self.profile.signer().public_key().expect("own key");
        let mut devices =
            crate::test_support::seed::first_devices(self.profile.device_id().to_crypto(), own_key);
        self.profile
            .keep_created_records(
                &account_id,
                &self.existing.identity_doc,
                &self.existing.signed_list(1, &devices),
                &crate::identity::AccountCreation::for_tests(),
            )
            .expect("first records kept");
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        devices
            .add(crate::test_support::seed::device_id(2), sibling)
            .expect("sibling listed");
        devices.revoke(&own_key).expect("own key revoked");
        self.profile
            .observe_received_own_list(
                &account_id,
                self.existing.doc.keys(),
                &self.existing.signed_list(2, &devices),
            )
            .expect("removing list observed");
        assert_eq!(
            self.profile.refuse_sending_when_removed().err(),
            Some(SdkError::OwnDeviceRemoved),
            "the device is removed"
        );
    }

    /// Stores one received grant, then damages its sealed key, as a record
    /// sealed under another root key would read.
    fn hold_a_damaged_received_grant(&self) {
        self.profile.damage_the_grant_stored_by(|| {
            let sender = format!("{}.{}", "11".repeat(32), "ee".repeat(32));
            let grant =
                received_write_grant_of(b"public", &MailboxId::new([0x11; 32]), &fresh_scalar(), 1);
            self.profile
                .vault
                .store_received_grant(
                    &self.profile.database,
                    &SenderDeviceAddress::parse(&sender).expect("sender address"),
                    &grant,
                )
                .expect("grant stored");
        });
    }

    /// The offer the user confirmed after the check code matched.
    async fn confirmed(&self) -> ConfirmedOffer<ScriptedNode> {
        let offer = self
            .profile
            .linking()
            .lock()
            .await
            .offer(&self.connector, &self.code)
            .await
            .expect("E1 to E7");
        let shown = offer.check_code().to_display_text();
        offer.confirm_typed(&shown).expect("confirmed")
    }

    /// The send of the profile, with the password confirmation spent.
    async fn send(&self) -> Result<ProvisioningReceipt, SendError> {
        let offer = self.confirmed().await;
        self.profile
            .send_linking(offer, UserAuthorization::for_test(&self.existing.account))
            .await
    }

    /// Nothing reached the node and no linking is pending.
    async fn assert_nothing_was_sent(&self) {
        assert_eq!(self.connector.reserved(), 0, "no ticket was reserved");
        assert_eq!(
            self.connector.put_blobs(),
            Vec::<Vec<u8>>::new(),
            "no provisioning was put"
        );
        assert!(
            self.profile.linking().lock().await.pending().is_none(),
            "no linking is pending"
        );
    }
}

fn unreadable(part: OwnProfilePart, cause: Option<SdkError>) -> SendError {
    SendError::OwnProfileUnreadable {
        part,
        source: cause.map(Box::new),
    }
}

/// The positive twin of every refusal below: the same construction, with
/// nothing damaged, sends one provisioning that carries the own grant.
#[tokio::test]
async fn a_profile_with_its_records_and_its_mailbox_sends_one_provisioning() {
    let scene = Scene::ready();

    let receipt = scene.send().await.expect("sent");

    assert_eq!(receipt.grants_total, 1, "the own grant of the one mailbox");
    assert_eq!(scene.connector.reserved(), 1);
    assert_eq!(scene.connector.put_blobs().len(), 1);
}

/// A send that carried on without the published records would hand the
/// new device an account that has no device list to join.
#[tokio::test]
async fn a_profile_that_published_no_records_refuses_the_send_and_puts_nothing() {
    let scene = Scene::bare();
    add_own_mailbox(&scene.profile, b"public");

    let refused = scene.send().await;

    assert_eq!(
        refused,
        Err(unreadable(
            OwnProfilePart::Device,
            Some(SdkError::OwnRecordsNotPublished)
        ))
    );
    scene.assert_nothing_was_sent().await;
}

/// An own mailbox whose write key is gone must not be left out of the
/// grants: the new device would hold an account that cannot write to it.
#[tokio::test]
async fn an_own_mailbox_whose_write_key_is_gone_refuses_the_send_and_puts_nothing() {
    let scene = Scene::ready();
    let names = scene
        .profile
        .database
        .names_with_prefix(WRITE_KEY_PREFIX)
        .expect("names");
    let [name] = names.as_slice() else {
        panic!("the one mailbox has one write key record, got {names:?}");
    };
    scene.profile.database.delete(name).expect("deleted");

    let refused = scene.send().await;

    assert_eq!(
        refused,
        Err(unreadable(
            OwnProfilePart::Device,
            Some(SdkError::Store(StoreCause(StoreError::Mailbox(
                MailboxError::OwnMailboxMalformed
            ))))
        ))
    );
    scene.assert_nothing_was_sent().await;
}

/// A received grant that does not open must not be dropped from the
/// provisioning: the new device would silently lack the right to write to a
/// contact's mailbox.
#[tokio::test]
async fn a_received_grant_that_does_not_open_refuses_the_send_and_puts_nothing() {
    let scene = Scene::ready();
    scene.hold_a_damaged_received_grant();

    let refused = scene.send().await;

    assert_eq!(
        refused,
        Err(unreadable(OwnProfilePart::ReceivedGrants, None))
    );
    scene.assert_nothing_was_sent().await;
}

/// The send from the profile keeps the one error of a removed device: never the
/// error of an unreadable profile, and nothing is bound, sent or pending.
#[tokio::test]
async fn linking_send_signs_nothing_for_a_removed_device() {
    let scene = Scene::bare();
    let offer = scene.confirmed().await;
    scene.create_then_remove_this_device();

    let refused = scene
        .profile
        .send_linking(offer, UserAuthorization::for_test(&scene.existing.account))
        .await;

    assert_eq!(refused.err(), Some(SendError::OwnDeviceRemoved));
    scene.assert_nothing_was_sent().await;
}
