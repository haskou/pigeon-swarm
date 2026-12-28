// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers (ADR 0021 section 2.7.1): the message
//! of a stranger is dropped before it is read and leaves no row, whichever queue it came through,
//! and everybody this device knows still gets through. Who a stranger is has its case table in
//! `pigeon_core::message_requests`; here each case is a real account with the rows the product
//! writes for it.

use pigeon_core::payload::BlobSource;
use pigeon_store::{
    contacts::plant_bytes_for_a_test,
    correspondents,
    error::{ContactError, StoreError},
    message_requests::plant_stranger_setting_for_a_test,
};

use super::*;
use crate::error::StoreCause;

const SETTING: &str = "message-request.v1.refuse-strangers";

fn refuse_strangers(bob: &Bob, refuse: bool) {
    bob.profile.set_refuses_strangers(refuse).unwrap();
}

fn open_from(bob: &Bob, message: &[u8], source: BlobSource) -> Result<Read, ReceiveError> {
    bob.profile
        .inbox(clock())
        .read_from(&bob.device.account, message, source)
        .map(|(received, _)| received)
}

/// `message` is refused as a stranger's from either queue, twice, and no row changes.
fn assert_refused_with_no_row(bob: &Bob, message: &[u8], who: &str) {
    let before = every_row(bob);
    for source in [
        BlobSource::IntroQueue,
        BlobSource::Mailbox,
        BlobSource::IntroQueue,
    ] {
        let refused = open_from(bob, message, source);

        assert!(
            matches!(refused, Err(ReceiveError::StrangerRefused)),
            "{who}, {source:?}: {refused:?}"
        );
        assert_eq!(every_row(bob), before, "{who}, {source:?}");
    }
}

/// The records of `from` accepted as a node serves them, with nothing added: a contact that was
/// only looked up.
fn looked_up(bob: &Bob, from: &Sender) {
    bob.profile
        .accept_contact_crypto(
            &from.account_id(),
            &from.device.doc_bytes,
            &from.device.list_bytes,
        )
        .unwrap();
}

#[test]
fn a_stranger_is_refused_with_no_row_and_no_prekey_and_its_message_opens_once_the_setting_is_off() {
    let bob = bob(2);
    let from = stranger(0);
    let message = bob.first_message_from(&from, 0, b"may I write to you?");
    let held = bob.held_ids();
    refuse_strangers(&bob, true);

    assert_refused_with_no_row(&bob, &message, "an unknown account");

    assert_eq!(bob.held_ids(), held, "no one-time prekey is spent");
    refuse_strangers(&bob, false);
    let opened = open_at(&bob, &message, 10);
    assert_eq!(opened.unwrap().as_slice(), b"may I write to you?");
    assert!(holds_request(&bob, &from), "off, it is a request");
    assert_eq!(bob.held_ids().len(), held.len() - 1);
}

#[test]
fn a_message_of_a_stranger_is_refused_before_it_is_decrypted() {
    let bob = bob(1);
    let mut garbled = bob.first_message_from(&stranger(0), 0, b"may I write to you?");
    *garbled.last_mut().unwrap() ^= 0x01;
    assert!(
        matches!(open_at(&bob, &garbled, 10), Err(ReceiveError::Core(_))),
        "off, the decryption refuses it"
    );
    refuse_strangers(&bob, true);

    assert_refused_with_no_row(&bob, &garbled, "a message that does not open");
}

#[test]
fn a_malformed_setting_refuses_strangers() {
    let bob = bob(1);
    let message = bob.first_message_from(&stranger(0), 0, b"may I write to you?");
    plant_stranger_setting_for_a_test(&bob.profile.database, &[0x00]).unwrap();

    assert_refused_with_no_row(&bob, &message, "under a damaged setting");
}

#[test]
fn a_deleted_contact_a_deleted_request_and_an_evicted_one_are_strangers_again() {
    let _cap = lower_request_cap(1);
    let bob = bob(0);
    let (contact, deleted, evicted) = (stranger(0), stranger(1), stranger(2));
    arrives(&bob, &contact, 0, 10);
    bob.profile.accept_request_for_a_test(&contact.account_id());
    bob.profile.delete_contact(&contact.account_id()).unwrap();
    arrives(&bob, &deleted, 0, 20);
    bob.profile
        .delete_message_request(&deleted.account_id())
        .unwrap();
    arrives(&bob, &evicted, 0, 30);
    arrives(&bob, &stranger(3), 0, 40);
    assert!(!holds_request(&bob, &evicted));
    refuse_strangers(&bob, true);

    for (who, from) in [
        ("a deleted contact", &contact),
        ("a deleted request", &deleted),
        ("an evicted request", &evicted),
    ] {
        let message = bob.first_message_from(from, 0, b"it is me again");
        assert_refused_with_no_row(&bob, &message, who);
    }
}

#[test]
fn an_accepted_a_looked_up_and_a_carried_account_still_get_through() {
    let bob = bob(0);
    let (added, seen, carried) = (stranger(0), stranger(1), stranger(2));
    looked_up(&bob, &added);
    bob.profile
        .add_correspondent_crypto(&added.account_id())
        .unwrap();
    looked_up(&bob, &seen);
    bob.profile
        .database
        .transaction(|transaction| {
            correspondents::add_carried_in(transaction, carried.account_id().as_bytes())
        })
        .unwrap();
    assert!(
        !holds_contact(&bob, &carried),
        "carried with no contact row"
    );
    refuse_strangers(&bob, true);

    // The intro queue is also what a contact falls back to when its grant is lost.
    for (who, from) in [
        ("added", &added),
        ("looked up", &seen),
        ("carried", &carried),
    ] {
        for source in [BlobSource::IntroQueue, BlobSource::Mailbox] {
            let message = bob.first_message_from(from, 0, b"it is me");
            let opened = open_from(&bob, &message, source);
            assert_eq!(opened.unwrap().as_slice(), b"it is me", "{who}, {source:?}");
        }
    }
}

/// The first message of an account makes its contact record: of a carried account that is a new
/// listed contact with a name, of a stranger it is a request.
#[test]
fn the_first_message_of_a_carried_account_tells_its_name_once_and_of_a_stranger_tells_nothing() {
    let bob = bob(0);
    let (carried, unknown) = (stranger(0), stranger(1));
    bob.profile
        .database
        .transaction(|transaction| {
            correspondents::add_carried_in(transaction, carried.account_id().as_bytes())
        })
        .unwrap();
    let mut told = bob.profile.contact_name_changes();

    for from in [&carried, &unknown] {
        let message = bob.first_message_from(from, 0, b"it is me");
        open_from(&bob, &message, BlobSource::IntroQueue).unwrap();
        assert!(holds_contact(&bob, from));
    }

    let carried = crate::identifiers::AccountId::from_crypto(carried.account_id());
    assert_eq!(told.try_recv(), Ok(carried));
    assert!(told.try_recv().is_err(), "nothing else was told");
}

#[test]
fn an_open_request_stays_and_its_next_message_still_arrives() {
    let bob = bob(0);
    let from = stranger(0);
    let mut session = bob.conversation(&from, 0);
    let first = from.seal(&mut session, b"first");
    assert!(open_at(&bob, &first, 10).is_ok());

    refuse_strangers(&bob, true);

    assert!(holds_request(&bob, &from), "the setting removes no request");
    let next = from.seal(&mut session, b"next");
    assert_eq!(open_at(&bob, &next, 20).unwrap().as_slice(), b"next");
}

/// The first message of a stranger, and what its open came to while another handle wrote.
struct OpenedWhile {
    bob: Bob,
    from: Sender,
    before: Vec<(String, Vec<u8>)>,
    opened: Result<Read, ReceiveError>,
}

/// Opens the first message of a stranger while another handle calls `meanwhile` between the read
/// of the contact and the commit.
fn opened_while(meanwhile: impl Fn(&Profile) + 'static) -> OpenedWhile {
    let bob = bob(2);
    let from = stranger(0);
    let message = bob.first_message_from(&from, 0, b"may I write to you?");
    let before = every_row(&bob);
    let other = bob.restarted();
    let hook = set_before_contact_store(move || meanwhile(&other));
    let opened = open_at(&bob, &message, 10);
    drop(hook);
    OpenedWhile {
        bob,
        from,
        before,
        opened,
    }
}

#[test]
fn a_setting_turned_on_while_a_message_is_opened_rolls_the_commit_back_whole() {
    let turned_on = opened_while(|other| other.set_refuses_strangers(true).unwrap());

    assert!(
        matches!(turned_on.opened, Err(ReceiveError::StrangerRefused)),
        "{:?}",
        turned_on.opened
    );
    let after: Vec<_> = every_row(&turned_on.bob)
        .into_iter()
        .filter(|(name, _)| name != SETTING)
        .collect();
    assert_eq!(after, turned_on.before, "only the setting is new");

    let untouched = opened_while(|_| {});
    assert!(untouched.opened.is_ok(), "control: {:?}", untouched.opened);
    assert!(holds_request(&untouched.bob, &untouched.from));
}

#[test]
fn a_damaged_correspondent_or_contact_record_keeps_its_error_and_is_no_stranger() {
    let bob = bob(0);
    let (correspondent, contact) = (stranger(0), stranger(1));
    super::super::plant_row_in(
        &bob.profile,
        &correspondents::record_name(&correspondent.account_id()),
        &[9],
    );
    let contact_name = format!("contact.v1.{}", digits(&contact));
    plant_bytes_for_a_test(&bob.profile.database, &contact_name, &[0xFF; 9]).unwrap();

    for refuse in [false, true] {
        refuse_strangers(&bob, refuse);
        for (from, expected) in [
            (&correspondent, ContactError::CorrespondentMalformed),
            (&contact, ContactError::ContactMalformed),
        ] {
            let message = bob.first_message_from(from, 0, b"hello");
            let refused = open_at(&bob, &message, 10);
            assert!(
                matches!(
                    &refused,
                    Err(ReceiveError::Records(SdkError::Store(StoreCause(
                        StoreError::Contact(found)
                    )))) if *found == expected
                ),
                "setting {refuse}, {expected:?}: {refused:?}"
            );
        }
    }
}
