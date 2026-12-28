// SPDX-License-Identifier: AGPL-3.0-only
//! The linking of a new device to an existing one against a real node, for the
//! tests that need a linked sibling: the part up to the reply, step four on the
//! existing device, the activation of the new device and the publication of its
//! keys. One copy for `linked_correspondents.rs`, `linking_from_profile.rs` and
//! `sibling_rotation.rs`; each test keeps its own existing-device type and lends
//! the borrowed parts as an [`ExistingDevice`].

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use pigeon_sdk::AccountId;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_crypto::clock::timeout;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::timer::TokioTimer;
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_sdk::{
    DeviceAccount, Profile,
    directory::DirectoryClient,
    linking::{NewDeviceLinking, NodeAddresses, ReplyOutcome, StepFour, WaitEnd, Watch},
    new_device_draft::{MemoryDrafter, ProfileEnvironment, publish_new_device_keys},
    port::DirectoryConnector,
};
use pigeon_store::own_mailboxes::OwnMailbox;

pub(crate) use crate::support::blobs_of;
use crate::support::mailboxes::register_at;
use crate::support::networks::network;

/// The one-time prekeys the linked device publishes: one per first message it
/// is sent in these tests.
const NEW_DEVICE_PREKEYS: usize = 3;

/// The existing device of a linking: what the helpers read of the test's own
/// type for it.
pub(crate) struct ExistingDevice<'a> {
    /// The profile of the existing device.
    pub(crate) profile: &'a Profile,
    /// The handle of its account the SDK takes.
    pub(crate) handle: &'a DeviceAccount,
    /// The account it belongs to.
    pub(crate) account_id: &'a AccountId,
    /// The password of the profile, which the linking asks again.
    pub(crate) password: &'a str,
}

impl<'a> ExistingDevice<'a> {
    /// The borrowed parts of the test's own existing device, which asks `password` again.
    pub(crate) fn of(
        profile: &'a Profile,
        handle: &'a DeviceAccount,
        account_id: &'a AccountId,
        password: &'a str,
    ) -> Self {
        Self {
            profile,
            handle,
            account_id,
            password,
        }
    }
}

/// The mailbox of `profile` in `public`, registered at the node `address` and
/// recorded as registered there.
pub(crate) async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile
        .mailbox_for_test(&network())
        .unwrap()
        .expect("a mailbox");
    let recorded = profile
        .registered_version_for_test(&mailbox, address)
        .unwrap();
    if recorded.is_none() {
        register_at(profile, &mailbox, address).await;
        profile.mark_registered_for_test(&mailbox, address).unwrap();
    }
    mailbox
}

/// The part of the linking up to the reply, from the invitation to the new
/// device's reply in the mailbox of `existing`: the provisioning carries the
/// grants that `existing` holds; the receipt must count
/// `expected_correspondents` correspondents. Returns the mailbox of
/// `existing`, where the reply waits.
async fn provision_and_reply(
    existing: &ExistingDevice<'_>,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    address: &str,
    expected_correspondents: usize,
) -> OwnMailbox {
    let code_text = linking.code().unwrap().to_text();
    let mailbox = registered_mailbox(existing.profile, address).await;
    let existing_linking = existing.profile.linking().clone();
    let offer = existing_linking
        .lock()
        .await
        .offer(&crate::support::connector(), &code_text)
        .await
        .expect("E1 to E7");
    let confirmed = offer.confirm_displayed_match();
    let authorization = existing
        .profile
        .authorize(existing.password.as_bytes())
        .unwrap();
    let receipt = existing
        .profile
        .send_linking(confirmed, authorization)
        .await
        .expect("E9");
    assert_eq!(receipt.correspondents_sent, expected_correspondents);
    assert_eq!(receipt.correspondents_not_carried, 0);

    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    linking.confirm_account_number().unwrap();
    let nodes = NodeAddresses {
        own_node: address.to_owned(),
        reply_node: address.to_owned(),
        directory_nodes: vec![address.to_owned()],
    };
    assert_eq!(
        linking
            .send_reply(&crate::support::connector(), drafter, &nodes)
            .await
            .unwrap(),
        ReplyOutcome::Sent
    );
    mailbox
}

/// Step four on `existing`: it reads the reply in `mailbox`, confirms the
/// account number and signs and publishes `DeviceList` v2, which lists the new
/// device.
async fn list_the_new_device(existing: &ExistingDevice<'_>, mailbox: &OwnMailbox, address: &str) {
    let replies = blobs_of(address, mailbox).await;
    let [reply] = replies.as_slice() else {
        panic!("one reply expected, got {}", replies.len());
    };
    existing
        .profile
        .inbox(Arc::new(SystemClock))
        .open_or_link(existing.handle, reply)
        .await
        .unwrap();
    let existing_linking = existing.profile.linking().clone();
    existing_linking
        .lock()
        .await
        .pending()
        .expect("a linking is pending")
        .confirm_account_number();
    let records = existing
        .profile
        .published_records(existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, _) = records.records_to_hand_out().unwrap();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    );
    existing_linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: existing.profile,
            account: existing.handle,
            identity_doc: records.identity_doc(),
            identity_doc_bytes: identity_doc,
            held_device_list: records.kept_list(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
}

/// Links a new device, protected by `new_device_password`, to `existing`
/// through the node at `address`, the way F06 does with one node for
/// everything, publishes its bundle and one-time prekeys there, and returns the
/// path of the profile the activation wrote in `folder`.
pub(crate) async fn link_new_device(
    existing: &ExistingDevice<'_>,
    address: &str,
    folder: &Path,
    new_device_password: &str,
    expected_correspondents: usize,
) -> PathBuf {
    let drafter = MemoryDrafter::new(
        new_device_password,
        ProfileEnvironment::system().test_cost(),
    )
    .unwrap();
    let mut linking = NewDeviceLinking::publish(
        crate::support::connector(),
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()),
    )
    .await
    .expect("the invitation is published");
    let mailbox = provision_and_reply(
        existing,
        &mut linking,
        &drafter,
        address,
        expected_correspondents,
    )
    .await;
    list_the_new_device(existing, &mailbox, address).await;
    let WaitEnd::Linked(linked) = timeout(
        &TokioTimer,
        Duration::from_secs(120),
        linking.wait(&crate::support::connector()),
    )
    .await
    .expect("the wait ends")
    .unwrap() else {
        panic!("the verified listing lists the device");
    };
    let path = folder.join("new-device.db");
    let profile =
        tokio::task::block_in_place(|| drafter.activate(&linked, &path)).expect("activation");
    publish_new_device_keys(
        &linked,
        &profile,
        &crate::support::connector(),
        address,
        NEW_DEVICE_PREKEYS,
        &SystemClock,
    )
    .await
    .expect("the bundle and the one-time prekeys of the new device are published");
    drop(profile);
    path
}
