// SPDX-License-Identifier: AGPL-3.0-only
//! The one accept function (`stored_contacts/accept.rs`): an account marked changed does not
//! become an accepted correspondent, whatever brought the mark and whenever it was stored, and
//! only the contact and its mark stay then. The profile is a real `SQLCipher` file, every record
//! is really signed, and the mark is the one the contact rules write for a conflict document.

use pigeon_crypto::handle::name::HandleName;
use pigeon_store::{
    contacts,
    correspondents::{self, AcceptedBy, trust},
    error::{ContactError, StoreError},
    sessions::plant_row_for_a_test,
};

use super::{BOB_SEED, Disk, PUBLIC, alice, fixture::Person, held, signed_records};
use crate::{
    contacts::StoredContact,
    error::{SdkError, StoreCause},
    profile::{
        Profile,
        directory::stored_contacts::{accept::AcceptedFrom, tests::set_before_accept_commit},
    },
};

const NODE: &str =
    "/ip4/10.0.0.1/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
/// A second node, another host with another peer id.
const OTHER_NODE: &str =
    "/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The conflict answer of a node: `person`'s account and identity key with the post-quantum key
/// of another account, beside `list`.
fn conflicting(person: &Person) -> Vec<u8> {
    person.identity_doc_with_pq_key_of(&Person::new(BOB_SEED), 1)
}

/// The three ways an add reaches the accept function.
#[derive(Clone, Copy, Debug)]
enum Add {
    Card,
    Entry,
    Plain,
}

const ADDS: [Add; 3] = [Add::Card, Add::Entry, Add::Plain];

impl Add {
    fn of(
        self,
        profile: &Profile,
        person: &Person,
        answers: &[(&[u8], &[u8])],
    ) -> Result<StoredContact, SdkError> {
        let account = person.account_id();
        match self {
            Self::Card => {
                let nodes: Vec<String> = answers.iter().map(|_| NODE.to_owned()).take(1).collect();
                profile
                    .add_contact_from_card_answers(&account, answers, &nodes)
                    .map(|(accepted, _)| accepted.contact)
            }
            Self::Entry => profile
                .add_contact_from_entry_answers(
                    &account,
                    answers,
                    &HandleName::normalize("alice.a").unwrap(),
                )
                .map(|(accepted, _)| accepted.contact),
            Self::Plain => profile.add_contact_from_answers(&account, answers),
        }
    }
}

fn marked(profile: &Profile, person: &Person) -> bool {
    profile
        .contact_trust_crypto(&person.account_id())
        .unwrap()
        .changed()
}

fn accepted(profile: &Profile, person: &Person) -> bool {
    profile
        .is_correspondent_crypto(&person.account_id())
        .unwrap()
}

/// `person` is held as a contact that is marked changed, and nothing more: no correspondent
/// record, no label and no kept node.
fn assert_only_held_and_marked(profile: &Profile, person: &Person, add: Add) {
    assert!(marked(profile, person), "{add:?}: the mark stays");
    assert!(!accepted(profile, person), "{add:?}");
    assert_eq!(held(profile, person).username(), None, "{add:?}");
    assert!(
        profile
            .kept_nodes_of_contact(&person.account_id())
            .unwrap()
            .is_none(),
        "{add:?}: no node is kept"
    );
}

/// `person` is held with the records of `(doc, list)` and then marked by a conflict document.
fn holds_marked(profile: &Profile, person: &Person, (doc, list): (&[u8], &[u8])) {
    profile
        .accept_contact_crypto(&person.account_id(), doc, list)
        .unwrap();
    marks(profile, person, list);
}

/// The contact rules refuse the conflict document of `person` and mark it.
fn marks(profile: &Profile, person: &Person, list: &[u8]) {
    let refused = profile.accept_contact_crypto(&person.account_id(), &conflicting(person), list);
    assert!(refused.is_err());
    assert!(marked(profile, person));
}

/// The user verified `person` before the mark: the profile holds the Verified bit.
fn verifies(profile: &Profile, person: &Person) {
    let own = profile.device_account().unwrap();
    let account = crate::identifiers::AccountId::from_crypto(person.account_id());
    let number = profile.contact_safety_number(&own, &account).unwrap();
    profile
        .verify_contact(&own, &account, number.digits())
        .unwrap();
}

#[test]
fn an_add_with_one_honest_and_one_conflicting_answer_leaves_the_contact_and_its_mark_only() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        let (other_doc, newer) = (
            conflicting(&alice),
            alice.device_list(2, &alice.first_devices()),
        );
        let answers: [(&[u8], &[u8]); 2] = [(&doc, &list), (&other_doc, &newer)];

        let added = match add {
            Add::Card => profile
                .add_contact_from_card_answers(
                    &alice.account_id(),
                    &answers,
                    &[NODE.to_owned(), OTHER_NODE.to_owned()],
                )
                .map(|(accepted, _)| accepted.contact),
            Add::Entry | Add::Plain => add.of(&profile, &alice, &answers),
        };

        assert_eq!(
            added.err(),
            Some(SdkError::ChangedIdentityNotAccepted),
            "{add:?}"
        );
        assert_eq!(held(&profile, &alice).identity_doc_bytes(), doc.as_slice());
        assert_only_held_and_marked(&profile, &alice, add);
    }
}

#[test]
fn records_that_are_refused_and_bring_the_mark_give_the_refusal_of_the_acceptance() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        profile
            .accept_contact_crypto(&alice.account_id(), &doc, &list)
            .unwrap();
        let before = contacts::load(&profile.database, &alice.account_id()).unwrap();
        let other_doc = conflicting(&alice);

        let added = add.of(&profile, &alice, &[(&other_doc, &list)]);

        assert_eq!(
            added.err(),
            Some(SdkError::ChangedIdentityNotAccepted),
            "{add:?}"
        );
        let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
        assert!(after == before, "{add:?}: the contact is as it was");
        assert_only_held_and_marked(&profile, &alice, add);
    }
}

#[test]
fn a_mark_that_another_handle_stores_between_the_two_commits_refuses_every_add() {
    for add in ADDS {
        let (disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        let other = disk.open();
        let (account, other_doc, same_list) =
            (alice.account_id(), conflicting(&alice), list.clone());
        let _hook = set_before_accept_commit(move || {
            let refused = other.accept_contact_crypto(&account, &other_doc, &same_list);
            assert!(refused.is_err());
        });

        let added = add.of(&profile, &alice, &[(&doc, &list)]);

        assert_eq!(
            added.err(),
            Some(SdkError::ChangedIdentityNotAccepted),
            "{add:?}"
        );
        assert_only_held_and_marked(&profile, &alice, add);
    }
}

#[test]
fn a_contact_that_another_handle_changes_between_the_two_commits_is_not_accepted() {
    for add in ADDS {
        let (disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        let other = disk.open();
        let (account, same_doc, newer) = (
            alice.account_id(),
            doc.clone(),
            alice.device_list(2, &alice.first_devices()),
        );
        let hook = set_before_accept_commit(move || {
            other
                .accept_contact_crypto(&account, &same_doc, &newer)
                .unwrap();
        });

        let added = add.of(&profile, &alice, &[(&doc, &list)]);
        drop(hook);

        assert_eq!(
            added.err(),
            Some(SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactChanged
            )))),
            "{add:?}"
        );
        assert!(!accepted(&profile, &alice), "{add:?}");
        assert_eq!(
            held(&profile, &alice).device_list_crypto().version(),
            2,
            "{add:?}: what the other handle stored stays"
        );
        assert_eq!(held(&profile, &alice).username(), None, "{add:?}");
    }
}

#[test]
fn an_account_marked_changed_is_not_added_as_a_correspondent_verified_or_not() {
    for verified in [false, true] {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        profile
            .accept_contact_crypto(&alice.account_id(), &doc, &list)
            .unwrap();
        if verified {
            verifies(&profile, &alice);
        }
        marks(&profile, &alice, &list);
        let account = crate::identifiers::AccountId::from_crypto(alice.account_id());

        let added = profile.add_correspondent(&account);
        let checked = profile.refuse_stored_change(alice.account_id().as_bytes());

        let refusal = Err(SdkError::ChangedIdentityNotAccepted);
        assert_eq!(added, refusal, "verified: {verified}");
        assert_eq!(checked, refusal, "verified: {verified}");
        assert!(!accepted(&profile, &alice));
    }
}

/// The control of the refusals: an account that was accepted before the mark stays accepted, and
/// adding it again goes on as before.
#[test]
fn an_account_accepted_before_the_mark_is_added_again_and_keeps_its_mark() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        add.of(&profile, &alice, &[(&doc, &list)]).unwrap();
        marks(&profile, &alice, &list);

        let again = add.of(&profile, &alice, &[(&doc, &list)]);

        assert!(again.is_ok(), "{add:?}: {:?}", again.err());
        assert_eq!(
            profile.add_correspondent_crypto(&alice.account_id()),
            Ok(())
        );
        assert_eq!(
            profile.refuse_stored_change(alice.account_id().as_bytes()),
            Ok(())
        );
        assert!(accepted(&profile, &alice) && marked(&profile, &alice));
    }
}

#[test]
fn an_account_with_no_contact_and_no_mark_is_accepted() {
    let (_disk, profile) = Disk::new();
    let alice = alice();

    assert_eq!(
        profile.refuse_stored_change(alice.account_id().as_bytes()),
        Ok(())
    );
    assert_eq!(
        profile.add_correspondent_crypto(&alice.account_id()),
        Ok(())
    );

    assert!(accepted(&profile, &alice));
}

/// A damaged record is never read as a good one: each keeps its own error, before any node is
/// asked and in the transaction that would accept the account.
#[test]
fn a_damaged_trust_or_correspondent_record_keeps_its_error_and_accepts_nobody() {
    let trust_name = |alice: &Person| {
        let correspondent = correspondents::record_name(&alice.account_id());
        correspondent.replace("correspondent.v1.", "trust.v1.")
    };
    let rows = [
        (
            correspondents::record_name(&alice().account_id()),
            ContactError::CorrespondentMalformed,
        ),
        (trust_name(&alice()), ContactError::TrustMalformed),
    ];
    for (name, cause) in rows {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = signed_records(&alice, 1, 1);
        holds_marked(&profile, &alice, (&doc, &list));
        plant_row_for_a_test(&profile.database, &name, &[9, 9]).unwrap();
        let error = || SdkError::Store(StoreCause(StoreError::Contact(cause)));

        let checked = profile.refuse_stored_change(alice.account_id().as_bytes());
        let added = profile.add_correspondent_crypto(&alice.account_id());

        assert_eq!(checked, Err(error()), "{name}");
        assert_eq!(added, Err(error()), "{name}");
        assert_eq!(
            profile
                .database
                .get(&name)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some([9, 9].as_slice()),
            "{name}: the damaged record is not overwritten"
        );
        if name.starts_with("trust.") {
            assert!(!accepted(&profile, &alice));
        }
    }
}

/// A person who made a new account from a new seed has other keys and another account number: the
/// new account is a stranger that is added as any other, also while the old one is marked, and the
/// records of the new account never mark the old one.
#[test]
fn an_account_of_a_new_seed_is_neither_marked_nor_refused() {
    let (_disk, profile) = Disk::new();
    let (old, new) = (alice(), Person::new(BOB_SEED));
    let (old_doc, old_list) = signed_records(&old, 1, 1);
    let (new_doc, new_list) = signed_records(&new, 1, 1);
    profile
        .accept_contact_crypto(&old.account_id(), &old_doc, &old_list)
        .unwrap();
    let served = profile.accept_contact_crypto(&old.account_id(), &new_doc, &new_list);
    assert!(matches!(served, Err(SdkError::PeerRecord(_))));
    assert!(!marked(&profile, &old), "the records of another account");
    marks(&profile, &old, &old_list);

    let added = profile.add_contact_from_answers(&new.account_id(), &[(&new_doc, &new_list)]);

    assert!(added.is_ok(), "{:?}", added.err());
    assert!(accepted(&profile, &new) && !marked(&profile, &new));
    assert!(!accepted(&profile, &old));
}

/// The label of an add by username is written with the acceptance, over the contact as it is held.
#[test]
fn an_accepted_entry_labels_the_contact_that_a_card_added_and_deletes_its_kept_nodes() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let list = alice.device_list(1, &alice.first_devices());
    Add::Card.of(&profile, &alice, &[(&doc, &list)]).unwrap();
    assert!(
        profile
            .kept_nodes_of_contact(&alice.account_id())
            .unwrap()
            .is_some()
    );

    let labelled = Add::Entry.of(&profile, &alice, &[(&doc, &list)]).unwrap();

    assert_eq!(labelled.username(), Some("alice.a"));
    assert_eq!(held(&profile, &alice).username(), Some("alice.a"));
    assert!(
        profile
            .kept_nodes_of_contact(&alice.account_id())
            .unwrap()
            .is_none()
    );
    assert!(
        !trust::load(&profile.database, &alice.account_id())
            .unwrap()
            .is_stored()
    );
}

// The texts of a message request, which an add accepts with the account.

/// `person` wrote first: the profile holds the contact, the open request and `texts`, each with
/// whether the held list names the device that sent it.
fn requested(profile: &Profile, person: &Person, texts: &[(&str, bool)]) -> (Vec<u8>, Vec<u8>) {
    let (doc, list) = signed_records(person, 1, 1);
    let account = person.account_id();
    profile
        .accept_contact_crypto(&account, &doc, &list)
        .unwrap();
    profile
        .write_request_head_for_a_test(&account, 100)
        .unwrap();
    for (time_ms, (text, listed)) in (1..).zip(texts) {
        assert!(profile.keep_request_text_for_a_test(
            &account,
            (time_ms, text.as_bytes()),
            *listed
        ));
    }
    (doc, list)
}

/// The chat with `person`, oldest first, and the texts that wait in the open request.
fn chat_and_waiting(profile: &Profile, person: &Person) -> (Vec<String>, usize) {
    let page = profile
        .history_page(&person.account_id(), None, 100)
        .unwrap();
    let chat = page
        .messages()
        .iter()
        .rev()
        .map(|message| String::from_utf8(message.text().to_vec()).unwrap())
        .collect();
    let account = crate::identifiers::AccountId::from_crypto(person.account_id());
    let waiting = profile.message_request_texts(&account);
    (chat, waiting.map_or(0, |texts| texts.texts().len()))
}

#[test]
fn every_add_moves_the_texts_of_the_request_and_deletes_the_one_of_an_unlisted_device() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let texts = [("one", true), ("a thief", false), ("two", true)];
        let (doc, list) = requested(&profile, &alice, &texts);
        assert_eq!(chat_and_waiting(&profile, &alice), (Vec::new(), 3));

        add.of(&profile, &alice, &[(&doc, &list)]).unwrap();

        let moved = vec!["one".to_owned(), "two".to_owned()];
        assert_eq!(chat_and_waiting(&profile, &alice), (moved, 0), "{add:?}");
        assert!(accepted(&profile, &alice), "{add:?}");
    }
}

#[test]
fn an_add_answers_how_many_texts_it_deleted_only_when_it_ended_a_request() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = requested(&profile, &alice, &[("a thief", false)]);
    let label = HandleName::normalize("alice.a").unwrap();
    let ended = || {
        profile
            .add_contact_from_entry_answers(&alice.account_id(), &[(&doc, &list)], &label)
            .unwrap()
            .0
            .ended_request
    };

    assert_eq!([ended(), ended()], [Some(1), None]);
}

#[test]
fn an_add_of_an_account_marked_changed_moves_no_text() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = requested(&profile, &alice, &[("one", true)]);
        marks(&profile, &alice, &list);

        let added = add.of(&profile, &alice, &[(&doc, &list)]);

        assert_eq!(added.err(), Some(SdkError::ChangedIdentityNotAccepted));
        assert_eq!(chat_and_waiting(&profile, &alice), (Vec::new(), 1));
    }
}

/// The last write of the transaction fails after the texts were moved: nothing of it stays.
#[test]
fn a_failure_after_the_move_rolls_the_texts_back_into_the_request() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (_, list) = requested(&profile, &alice, &[("one", true), ("two", true)]);
    let contact = held(&profile, &alice);
    assert_eq!(contact.device_list_bytes(), list.as_slice());
    profile.note_lists_fetched_for_a_test(&contact);
    let basis = || profile.read_contact(&alice.account_id()).unwrap().unwrap();

    let failed = profile.accept_on(basis(), AcceptedFrom::Other, &|_, _| {
        Err(StoreError::BackendFault(None))
    });

    assert_eq!(
        failed.err(),
        Some(SdkError::Store(StoreCause(StoreError::BackendFault(None))))
    );
    assert_eq!(chat_and_waiting(&profile, &alice), (Vec::new(), 2));
    assert!(!accepted(&profile, &alice));
    // The control: the same acceptance with no failure moves them.
    profile
        .accept_on(basis(), AcceptedFrom::Other, &|_, _| Ok(()))
        .unwrap();
    assert_eq!(chat_and_waiting(&profile, &alice).0.len(), 2);
}

#[test]
fn a_request_with_a_damaged_head_and_sound_texts_is_accepted_with_its_texts() {
    for add in ADDS {
        let (_disk, profile) = Disk::new();
        let alice = alice();
        let (doc, list) = requested(&profile, &alice, &[("one", true), ("a thief", false)]);
        profile.damage_request_head_for_a_test(&alice.account_id());

        let added = add.of(&profile, &alice, &[(&doc, &list)]);

        assert!(added.is_ok(), "{add:?}: {:?}", added.err());
        let moved = vec!["one".to_owned()];
        assert_eq!(chat_and_waiting(&profile, &alice), (moved, 0), "{add:?}");
        assert!(accepted(&profile, &alice), "{add:?}");
    }
}

#[test]
fn an_acceptance_that_ends_a_request_with_a_damaged_head_counts_its_deleted_texts() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    requested(&profile, &alice, &[("a thief", false)]);
    profile.damage_request_head_for_a_test(&alice.account_id());
    profile.note_lists_fetched_for_a_test(&held(&profile, &alice));
    let basis = profile.read_contact(&alice.account_id()).unwrap().unwrap();

    let ended = profile
        .accept_on(basis, AcceptedFrom::Other, &|_, _| Ok(()))
        .unwrap();

    assert_eq!(ended.ended_request, Some(1));
}

/// How `person` was accepted, as the profile file says it.
fn accepted_by(profile: &Profile, person: &Person) -> Option<AcceptedBy> {
    let accepted = profile.accepted_contact(&person.account_id()).unwrap();
    accepted.map(|accepted| accepted.by)
}

#[test]
fn each_add_keeps_the_way_the_user_added_the_account_also_when_it_asked_first() {
    for (add, with_a_request, without) in [
        (Add::Card, AcceptedBy::Card, AcceptedBy::Card),
        (Add::Entry, AcceptedBy::Username, AcceptedBy::Username),
        (Add::Plain, AcceptedBy::Request, AcceptedBy::NotKnown),
    ] {
        for (asked, expected) in [(true, with_a_request), (false, without)] {
            let (_disk, profile) = Disk::new();
            let alice = alice();
            let (doc, list) = if asked {
                requested(&profile, &alice, &[("may I?", true)])
            } else {
                signed_records(&alice, 1, 1)
            };
            assert_eq!(accepted_by(&profile, &alice), None);

            add.of(&profile, &alice, &[(&doc, &list)]).unwrap();
            assert_eq!(accepted_by(&profile, &alice), Some(expected), "{add:?}");

            for later in ADDS {
                later.of(&profile, &alice, &[(&doc, &list)]).unwrap();
                assert_eq!(accepted_by(&profile, &alice), Some(expected), "{add:?}");
            }
        }
    }
}
