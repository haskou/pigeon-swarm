// SPDX-License-Identifier: AGPL-3.0-only
//! The lines about the devices of a contact through the owned handle (ADR 0028 section 2.9): the
//! list of one contact, the acknowledgement that takes a line, and the wake that tells the app to
//! list again. What a line takes back of the stored notices is checked at the profile
//! (`profile/directory/stored_contacts/tests/revoked_keys`) and at the store.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Timer as _, device::DeviceId, mothers};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::RecordKind;

use super::{
    contact_list::{home_with, running},
    fixture::{Home, card_of, start, within},
    net::Script,
    recheck::connections,
};
use crate::{
    ContactDeviceChange, ContactDeviceChangeError, ContactDeviceChangeKind, Profile,
    error::SdkError,
    handle::{ContactDeviceNoticeWake, Handle, HandleError},
    identifiers::AccountId,
    test_profile_net::Peer,
};

const SEED: &[u8; 64] = &[b'5'; 64];

/// The signed list of `peer` of `version` that holds its first device and `listed` more, the first
/// `revoked` of them revoked. The keys are the same for every list of one `keys`.
fn list_of(
    peer: &Peer,
    version: u64,
    keys: &[pigeon_crypto::device_auth::DeviceAuthPublicKey],
    revoked: usize,
) -> Vec<u8> {
    let mut devices = peer.first_devices();
    for (id, key) in (20..).zip(keys) {
        devices.add(DeviceId::new(id).unwrap(), *key).unwrap();
    }
    for key in &keys[..revoked] {
        devices.revoke(key).unwrap();
    }
    peer.device_list(version, &devices)
}

/// A contact with three more devices, and its records as a node serves them.
struct Contact {
    peer: Peer,
    keys: [pigeon_crypto::device_auth::DeviceAuthPublicKey; 3],
    doc: Vec<u8>,
}

impl Contact {
    fn new() -> Self {
        let peer = Peer::new(SEED);
        let doc = peer.identity_doc();
        Self {
            peer,
            keys: std::array::from_fn(|_| mothers::device_auth_public_key()),
            doc,
        }
    }

    fn id(&self) -> AccountId {
        AccountId::from_crypto(self.peer.account_id())
    }

    /// The profile learned that the first `revoked` devices were removed.
    fn learned(&self, profile: &Profile, revoked: usize) {
        for (version, revoked) in [(1, 0), (2, revoked)] {
            profile
                .accept_contact_crypto(
                    &self.peer.account_id(),
                    &self.doc,
                    &list_of(&self.peer, version, &self.keys, revoked),
                )
                .unwrap();
        }
    }

    /// The running handle fetches the records of the contact again and meets the list of
    /// `version`, which revokes the first `revoked` devices.
    async fn fetched(&self, handle: &Handle, script: &Script, version: u64, revoked: usize) {
        script.serve_names();
        let list = list_of(&self.peer, version, &self.keys, revoked);
        for (kind, bytes) in [
            (RecordKind::IdentityDoc, self.doc.clone()),
            (RecordKind::DeviceList, list),
        ] {
            script
                .names
                .serve(*self.peer.account_id().as_bytes(), kind, bytes);
        }
        handle
            .add_contact(&card_of(&self.peer.account_id()))
            .await
            .unwrap();
    }

    /// A profile file that learned the removal of `revoked` devices.
    fn home(&self, revoked: usize) -> Home {
        home_with(|profile| self.learned(profile, revoked))
    }
}

/// A line of a profile that is closed again: its command is built, not served.
pub(super) fn a_line() -> ContactDeviceChange {
    let contact = Contact::new();
    let mut line = None;
    home_with(|profile| {
        contact.learned(profile, 1);
        line = profile.contact_device_changes(contact.id()).unwrap().pop();
    });
    line.unwrap()
}

/// The counts of the lines of `contact`.
async fn counts(handle: &Handle, contact: &Contact) -> Vec<u32> {
    let changes = handle.contact_device_changes(contact.id()).await.unwrap();
    changes.iter().map(ContactDeviceChange::count).collect()
}

/// Whether `wake` has nothing unseen.
async fn is_quiet(wake: &mut ContactDeviceNoticeWake) -> bool {
    tokio::select! {
        biased;
        _ = wake.next() => false,
        () = TokioTimer.sleep(Duration::from_millis(50)) => true,
    }
}

#[tokio::test]
async fn one_line_counts_the_named_and_the_counted_removals_and_its_acknowledgement_ends_both() {
    within(async {
        let contact = Contact::new();
        let home = home_with(|profile| {
            contact.learned(profile, 2);
            profile.plant_counted_removals_for_a_test(&contact.peer.account_id(), 3);
        });
        let (handle, script) = running(&home).await;

        let mut changes = handle.contact_device_changes(contact.id()).await.unwrap();

        assert_eq!(changes.len(), 1, "one line of one kind");
        let line = changes.remove(0);
        assert_eq!(line.kind(), ContactDeviceChangeKind::Removed);
        assert_eq!(line.count(), 5);
        assert!(line.last_seen().is_some());
        handle
            .acknowledge_contact_device_change(line)
            .await
            .unwrap();
        assert_eq!(counts(&handle, &contact).await, []);
        assert_eq!(connections(&script), [0, 0, 0], "no node was asked");
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_no_contact_has_no_line() {
    within(async {
        let home = Contact::new().home(1);
        let (handle, _script) = running(&home).await;
        let stranger = AccountId::from_crypto(Peer::new(&[b'6'; 64]).account_id());

        let changes = handle.contact_device_changes(stranger).await.unwrap();

        assert!(changes.is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_line_that_is_not_acknowledged_survives_a_close() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(1);
        let (first, _) = running(&home).await;
        assert_eq!(counts(&first, &contact).await, [1]);
        first.close().await.unwrap();

        let (second, _) = running(&home).await;

        assert_eq!(counts(&second, &contact).await, [1]);
    })
    .await;
}

#[tokio::test]
async fn a_removal_between_the_list_and_the_acknowledgement_stays_pending() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(1);
        let (handle, script) = running(&home).await;
        let line = handle
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);
        contact.fetched(&handle, &script, 3, 2).await;
        assert_eq!(counts(&handle, &contact).await, [2]);

        handle
            .acknowledge_contact_device_change(line)
            .await
            .unwrap();

        assert_eq!(counts(&handle, &contact).await, [1], "the user saw one");
    })
    .await;
}

#[tokio::test]
async fn a_line_of_another_handle_is_refused_before_any_read() {
    within(async {
        let contact = Contact::new();
        let first_home = contact.home(1);
        let (first, _) = running(&first_home).await;
        let home = contact.home(1);
        let (second, _) = running(&home).await;
        let own = second
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);
        let foreign = first
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);

        let refused = second.acknowledge_contact_device_change(foreign).await;

        assert!(matches!(
            refused,
            Err(HandleError::ContactDeviceChange(
                ContactDeviceChangeError::OfAnotherHandle
            ))
        ));
        assert_eq!(counts(&second, &contact).await, [1], "it stays pending");
        // Control: the line this handle listed is taken.
        second.acknowledge_contact_device_change(own).await.unwrap();
        assert_eq!(counts(&second, &contact).await, []);
    })
    .await;
}

#[tokio::test]
async fn a_record_that_does_not_decode_is_an_error_and_never_an_empty_list() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(1);
        let opener = home.opener();
        let (id, account) = (contact.id(), contact.peer.account_id());
        // The open refuses such a record, so it is damaged after the open and before the first
        // command, with a line that this open listed.
        let (sender, receiver) = std::sync::mpsc::channel();
        let handle = Handle::spawn_on(
            super::fixture::runtime(),
            crate::handle::HandleLimits::default(),
            Arc::new(pigeon_platform::clock::SystemClock),
            super::net::Net(Script::new()),
            move || {
                let profile = opener()?;
                sender
                    .send(profile.contact_device_changes(id).unwrap().remove(0))
                    .unwrap();
                profile.damage_contact_device_notices_for_a_test(&account);
                Ok(profile)
            },
        )
        .await
        .unwrap();
        let shown = receiver.recv().unwrap();

        let listed = handle.contact_device_changes(contact.id()).await;
        let ended = handle.acknowledge_contact_device_change(shown).await;

        assert!(matches!(listed, Err(HandleError::Sdk(SdkError::Store(_)))));
        assert!(matches!(ended, Err(HandleError::Sdk(SdkError::Store(_)))));
    })
    .await;
}

#[tokio::test]
async fn the_wake_fires_after_a_commit_that_raised_a_notice_and_after_an_acknowledgement() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(0);
        let (handle, script) = running(&home).await;
        let mut wake = handle.contact_device_notice_wake();
        assert!(wake.next().await.is_some(), "a new wake is ready at once");
        // Control: a commit that raises nothing does not wake.
        contact.fetched(&handle, &script, 3, 0).await;
        assert!(is_quiet(&mut wake).await);

        contact.fetched(&handle, &script, 4, 2).await;

        assert!(wake.next().await.is_some(), "the removal woke the app");
        assert!(is_quiet(&mut wake).await, "one commit is one wake");
        let line = handle
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);
        assert_eq!(line.count(), 2);
        handle
            .acknowledge_contact_device_change(line)
            .await
            .unwrap();
        assert!(wake.next().await.is_some(), "another view lists again");
        assert!(is_quiet(&mut wake).await);
    })
    .await;
}

#[tokio::test]
async fn a_change_of_the_contacts_does_not_wake_the_list_of_the_own_devices() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(0);
        let (handle, script) = running(&home).await;
        let mut own = handle.own_device_notice_wake();
        assert!(own.next().await.is_some(), "born ready");

        contact.fetched(&handle, &script, 3, 1).await;

        assert_eq!(counts(&handle, &contact).await, [1], "premise");
        tokio::select! {
            biased;
            _ = own.next() => panic!("the own devices did not change"),
            () = TokioTimer.sleep(Duration::from_millis(50)) => {}
        }
    })
    .await;
}

#[tokio::test]
async fn the_wake_ends_with_the_owner_thread() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let mut wake = handle.contact_device_notice_wake();
        assert!(wake.next().await.is_some(), "born ready");

        handle.close().await.unwrap();

        assert_eq!(wake.next().await, None);
    })
    .await;
}
