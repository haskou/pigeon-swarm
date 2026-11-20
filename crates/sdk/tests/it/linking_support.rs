// SPDX-License-Identifier: AGPL-3.0-only
//! The linking of a new device to an existing one against a real node, for the
//! tests that need a linked sibling: the part up to the reply, step four on the
//! existing device, the activation of the new device and the publication of its
//! keys. One copy for `linked_correspondents.rs`, `sibling_grant.rs` and
//! `sibling_rotation.rs`; each test keeps its own existing-device type and lends
//! the borrowed parts as an [`ExistingDevice`].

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

use pigeon_crypto::{
    account::AccountId, mailbox_registration::MailboxRegistration, write_grant::WriteGrant,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_sdk::{
    DeviceAccount, Libp2pConnector, MailboxVault as _, Profile,
    directory::DirectoryClient,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice,
        ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::grants::network;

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

/// What the provisioning of the new device carries besides the own grant of the
/// existing device.
pub(crate) struct Carried {
    /// The correspondents the receipt must count.
    pub(crate) expected_correspondents: usize,
    /// The grants of correspondents' mailboxes that the existing device holds
    /// and carries as well.
    pub(crate) more_grants: Vec<CarriedGrant>,
}

impl Carried {
    /// A provisioning of an existing device that holds no correspondent.
    pub(crate) const fn none() -> Self {
        Self {
            expected_correspondents: 0,
            more_grants: Vec::new(),
        }
    }
}

/// The mailbox of `profile` in `public`, registered at the node `address` and
/// recorded as registered there.
pub(crate) async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile.load(&network()).unwrap().expect("a mailbox");
    let record = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .register(&record, profile.refuse_when_removed().unwrap())
        .await
        .unwrap();
    profile.mark_registered(&mailbox, address).unwrap();
    mailbox
}

/// Every blob in the mailbox at `address`, oldest first.
pub(crate) async fn blobs_of(address: &str, mailbox: &OwnMailbox) -> Vec<Vec<u8>> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// The part of the linking up to the reply, from the invitation to the new
/// device's reply in the mailbox of `existing`: the provisioning carries the
/// own grant of `existing` and the grants of `carried`; the receipt must count
/// `carried.expected_correspondents` correspondents. Returns the mailbox of
/// `existing`, where the reply waits.
async fn provision_and_reply(
    existing: &ExistingDevice<'_>,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    address: &str,
    carried: Carried,
) -> OwnMailbox {
    let code_text = linking.code().unwrap().to_text();
    let mailbox = registered_mailbox(existing.profile, address).await;
    let existing_key = existing.profile.device().auth_key().public_key().unwrap();
    let own_grant = CarriedGrant::new(
        GrantSender::of_device(existing.account_id, &existing_key),
        WriteGrant::new(
            network(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        ),
    );
    let existing_linking = existing.profile.linking().clone();
    let offer = existing_linking
        .lock()
        .await
        .offer(&Libp2pConnector, &code_text, CodeOrigin::Scanned)
        .await
        .expect("E1 to E7");
    let confirmed = offer.confirm_displayed_match().expect("E8");
    let records = existing
        .profile
        .published_records(existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let receipt = existing_linking
        .lock()
        .await
        .send(
            confirmed,
            existing
                .profile
                .authorize(existing.password.as_bytes())
                .unwrap(),
            existing.profile,
            &OwnDevice {
                account: existing.handle,
                device_key: existing.profile.device().auth_key(),
                identity_doc,
                device_list,
                verified_device_list: records.device_list(),
            },
            std::iter::once(own_grant)
                .chain(carried.more_grants)
                .collect(),
        )
        .await
        .expect("E9");
    assert_eq!(receipt.correspondents_sent, carried.expected_correspondents);
    assert_eq!(receipt.correspondents_not_carried, 0);

    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    linking.confirm_safety_number().unwrap();
    let nodes = NodeAddresses {
        own_node: address.to_owned(),
        reply_node: address.to_owned(),
        directory_nodes: vec![address.to_owned()],
    };
    assert_eq!(
        linking
            .send_reply(&Libp2pConnector, drafter, &nodes)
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
        .confirm_safety_number();
    let records = existing
        .profile
        .published_records(existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, _) = records.records_to_hand_out().unwrap();
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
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
    (address, folder): (&str, &Path),
    new_device_password: &str,
    carried: Carried,
) -> PathBuf {
    let drafter = MemoryDrafter::new(
        new_device_password,
        DraftEnvironment::system().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy()),
    )
    .unwrap();
    let mut linking = NewDeviceLinking::publish(
        Libp2pConnector,
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()),
    )
    .await
    .expect("the invitation is published");
    let mailbox = provision_and_reply(existing, &mut linking, &drafter, address, carried).await;
    list_the_new_device(existing, &mailbox, address).await;
    let WaitEnd::Linked(linked) =
        tokio::time::timeout(Duration::from_secs(120), linking.wait(&Libp2pConnector))
            .await
            .expect("the wait ends")
            .unwrap()
    else {
        panic!("the verified listing lists the device");
    };
    let path = folder.join("new-device.db");
    let profile =
        tokio::task::block_in_place(|| drafter.activate(&linked, &path)).expect("activation");
    publish_new_device_keys(
        &linked,
        &profile,
        &Libp2pConnector,
        address,
        NEW_DEVICE_PREKEYS,
        &SystemClock,
    )
    .await
    .expect("the bundle and the one-time prekeys of the new device are published");
    drop(profile);
    path
}
