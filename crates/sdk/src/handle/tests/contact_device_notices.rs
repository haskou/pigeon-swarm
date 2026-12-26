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

/// A contact with three more devices and two that it adds later, and its records as a node serves
/// them.
struct Contact {
    peer: Peer,
    keys: [pigeon_crypto::device_auth::DeviceAuthPublicKey; 3],
    later: [pigeon_crypto::device_auth::DeviceAuthPublicKey; 2],
    doc: Vec<u8>,
}

/// How a later list of a contact differs from its first one: the first `revoked` of its three
/// devices are revoked and the first `added` of the later ones are listed.
#[derive(Clone, Copy)]
struct Changed {
    revoked: usize,
    added: usize,
}

/// A list that revokes `revoked` devices and adds none.
const fn revoking(revoked: usize) -> Changed {
    Changed { revoked, added: 0 }
}

/// A list that adds `added` devices and revokes none.
const fn adding(added: usize) -> Changed {
    Changed { revoked: 0, added }
}

impl Contact {
    fn new() -> Self {
        let peer = Peer::new(SEED);
        let doc = peer.identity_doc();
        Self {
            peer,
            keys: std::array::from_fn(|_| mothers::device_auth_public_key()),
            later: std::array::from_fn(|_| mothers::device_auth_public_key()),
            doc,
        }
    }

    /// The signed list of `version` that differs from the first one by `changed`. The keys are the
    /// same for every list of one contact.
    fn list(&self, version: u64, changed: Changed) -> Vec<u8> {
        let mut devices = self.peer.first_devices();
        let listed = self.keys.iter().chain(&self.later[..changed.added]);
        for (id, key) in (20..).zip(listed) {
            devices.add(DeviceId::new(id).unwrap(), *key).unwrap();
        }
        for key in &self.keys[..changed.revoked] {
            devices.revoke(key).unwrap();
        }
        self.peer.device_list(version, &devices)
    }

    fn id(&self) -> AccountId {
        AccountId::from_crypto(self.peer.account_id())
    }

    /// The profile learned the first list of the contact, then the one that differs by `changed`.
    fn learned(&self, profile: &Profile, changed: Changed) {
        for (version, changed) in [(1, revoking(0)), (2, changed)] {
            profile
                .accept_contact_crypto(
                    &self.peer.account_id(),
                    &self.doc,
                    &self.list(version, changed),
                )
                .unwrap();
        }
    }

    /// The running handle fetches the records of the contact again and meets the list of
    /// `version`, which differs from the first one by `changed`.
    async fn fetched(&self, handle: &Handle, script: &Script, version: u64, changed: Changed) {
        script.serve_names();
        let list = self.list(version, changed);
        for (kind, bytes) in [
            (RecordKind::IdentityDoc, self.doc.clone()),
            (RecordKind::DeviceList, list),
        ] {
            script
                .names
                .serve(*self.peer.account_id().as_bytes(), kind, bytes);
        }
        handle
            .add_contact(
                &crate::NetworkId::public(),
                &card_of(&self.peer.account_id()),
            )
            .await
            .unwrap();
    }

    /// A profile file that learned the list that differs from the first one by `changed`.
    fn home(&self, changed: Changed) -> Home {
        home_with(|profile| self.learned(profile, changed))
    }
}

/// A line of a profile that is closed again: its command is built, not served.
pub(super) fn a_line() -> ContactDeviceChange {
    let contact = Contact::new();
    let mut line = None;
    home_with(|profile| {
        contact.learned(profile, revoking(1));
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
            contact.learned(profile, revoking(2));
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
        let home = Contact::new().home(revoking(1));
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
        let home = contact.home(revoking(1));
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
        let home = contact.home(revoking(1));
        let (handle, script) = running(&home).await;
        let line = handle
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);
        contact.fetched(&handle, &script, 3, revoking(2)).await;
        assert_eq!(counts(&handle, &contact).await, [2]);

        handle
            .acknowledge_contact_device_change(line)
            .await
            .unwrap();

        assert_eq!(counts(&handle, &contact).await, [1], "the user saw one");
    })
    .await;
}

/// The kind and the count of each line of `contact`, in the order of the list.
async fn lines(handle: &Handle, contact: &Contact) -> Vec<(ContactDeviceChangeKind, u32)> {
    let changes = handle.contact_device_changes(contact.id()).await.unwrap();
    changes
        .iter()
        .map(|change| (change.kind(), change.count()))
        .collect()
}

#[tokio::test]
async fn the_added_devices_are_a_line_of_their_own_after_the_removed_ones() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(Changed {
            revoked: 2,
            added: 1,
        });
        let (handle, script) = running(&home).await;

        let mut changes = handle.contact_device_changes(contact.id()).await.unwrap();

        assert_eq!(
            lines(&handle, &contact).await,
            [
                (ContactDeviceChangeKind::Removed, 2),
                (ContactDeviceChangeKind::Added, 1)
            ]
        );
        let added = changes.pop().unwrap();
        assert!(added.last_seen().is_some());
        handle
            .acknowledge_contact_device_change(added)
            .await
            .unwrap();
        assert_eq!(
            lines(&handle, &contact).await,
            [(ContactDeviceChangeKind::Removed, 2)],
            "the other kind stays"
        );
        assert_eq!(connections(&script), [0, 0, 0], "no node was asked");
    })
    .await;
}

#[tokio::test]
async fn an_addition_between_the_list_and_the_acknowledgement_stays_and_each_commit_wakes() {
    within(async {
        let contact = Contact::new();
        let home = contact.home(adding(1));
        let (handle, script) = running(&home).await;
        let mut wake = handle.contact_device_notice_wake();
        assert!(wake.next().await.is_some(), "born ready");
        let line = handle
            .contact_device_changes(contact.id())
            .await
            .unwrap()
            .remove(0);
        assert_eq!(line.kind(), ContactDeviceChangeKind::Added);
        contact.fetched(&handle, &script, 3, adding(2)).await;
        assert!(wake.next().await.is_some(), "the addition woke the app");
        assert_eq!(counts(&handle, &contact).await, [2]);

        handle
            .acknowledge_contact_device_change(line)
            .await
            .unwrap();

        assert_eq!(
            lines(&handle, &contact).await,
            [(ContactDeviceChangeKind::Added, 1)],
            "the user saw one"
        );
        assert!(wake.next().await.is_some(), "another view lists again");
    })
    .await;
}

#[tokio::test]
async fn a_line_of_another_handle_is_refused_before_any_read() {
    within(async {
        let contact = Contact::new();
        let first_home = contact.home(revoking(1));
        let (first, _) = running(&first_home).await;
        let home = contact.home(revoking(1));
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
        let home = contact.home(revoking(1));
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
        let home = contact.home(revoking(0));
        let (handle, script) = running(&home).await;
        let mut wake = handle.contact_device_notice_wake();
        assert!(wake.next().await.is_some(), "a new wake is ready at once");
        // Control: a commit that raises nothing does not wake.
        contact.fetched(&handle, &script, 3, revoking(0)).await;
        assert!(is_quiet(&mut wake).await);

        contact.fetched(&handle, &script, 4, revoking(2)).await;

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
        let home = contact.home(revoking(0));
        let (handle, script) = running(&home).await;
        let mut own = handle.own_device_notice_wake();
        assert!(own.next().await.is_some(), "born ready");

        contact.fetched(&handle, &script, 3, revoking(1)).await;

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
