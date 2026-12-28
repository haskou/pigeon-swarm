// SPDX-License-Identifier: AGPL-3.0-only
//! The names that are compared, with the texts of the account library: which
//! names look equal, with which numbers they are made, and when the UI is told.

use std::time::Duration;

use pigeon_sdk::linking_code::CheckCode;
use tokio::time::Instant;

use super::{ALL_REST, Entry, Names, all_are_due, before};
use crate::backend::chat::account::recording::account;
use crate::backend::chat::list::Listed;
use crate::backend::chat::session::key_of;
use crate::model::shell::{Names as Compared, Whose};
use crate::port::chat::{ContactName, Findable, KnownNames, Me, NamedAccount};
use crate::port::doubles::chat::{me, own_name};

/// The own account of these tests.
const OWN: u8 = 0;

fn chosen(name: &str) -> ContactName {
    ContactName::chosen(name.to_owned())
}

/// The first group of the account number of the account of `byte`.
fn first_group(byte: u8) -> String {
    CheckCode::of(&account(byte))
        .to_display_text()
        .chars()
        .take(4)
        .collect()
}

/// An account of the tests whose number starts with four letters.
fn with_letters() -> u8 {
    (100..=u8::MAX)
        .find(|byte| first_group(*byte).chars().all(char::is_alphabetic))
        .expect("about one account in four")
}

/// The entry of the account of `byte`, shown as `name`.
fn entry(byte: u8, name: &str) -> Entry {
    let account = account(byte);
    Entry::new(key_of(&account), CheckCode::of(&account), chosen(name))
}

/// The contact of `byte` with the alias `alias` and the name `name` of its own.
fn aliased(byte: u8, alias: &str, name: &str) -> Entry {
    Entry {
        chosen: Some(chosen(name)),
        ..entry(byte, alias)
    }
}

/// The names of the own account [`OWN`] and of `contacts`.
fn names(contacts: Vec<Entry>) -> Names {
    let mut names = Names::default();
    names.own_account(&account(OWN));
    names.every_contact(contacts, true);
    names
}

/// What the UI is told of `names`.
#[track_caller]
fn told(names: &mut Names) -> KnownNames {
    (*names.news().expect("the names changed")).clone()
}

/// The entry of the account of `byte` among `every`.
#[track_caller]
fn of(every: &[NamedAccount], byte: u8) -> &NamedAccount {
    let key = key_of(&account(byte));
    let mut every = every.iter();
    every.find(|named| named.account == key).expect("an entry")
}

/// Whether a warning is due on the account `one` of the kind `whose`.
fn warns(known: &KnownNames, whose: Whose, one: &NamedAccount) -> bool {
    Compared::of(std::sync::Arc::new(known.clone())).warns(whose, one.account, &one.shown)
}

#[test]
fn two_contacts_whose_names_look_equal_share_a_text_of_each_length() {
    // Letter case, a character that draws nothing and the end of a number.
    let behind = format!("Ada {}", first_group(1));
    let every = vec![
        entry(1, "Ada"),
        entry(2, "ADA"),
        entry(3, "A\u{200b}da"),
        entry(4, &behind),
        entry(5, "Bruno"),
    ];
    let known = told(&mut names(every));
    for (byte, shares) in [(2, true), (3, true), (4, true), (5, false)] {
        let (one, other) = (of(&known.contacts, 1), of(&known.contacts, byte));
        let (one, other) = (&one.texts, &other.texts);
        for (one, other) in [
            (one.for_mark(), other.for_mark()),
            (one.for_warning(), other.for_warning()),
        ] {
            let share = one.iter().any(|text| other.contains(text));
            assert_eq!(share, shares, "the account of {byte}");
        }
    }
}

#[test]
fn a_request_with_the_letters_of_its_own_number_behind_a_name_is_read_whole() {
    let stranger = with_letters();
    let name = format!("Ada {}", first_group(stranger));
    let mut held = names(vec![entry(1, "Ada")]);
    held.requests = vec![entry(stranger, &name)];
    let known = told(&mut held);
    assert!(!warns(
        &known,
        Whose::Request,
        of(&known.requests, stranger)
    ));

    // The same account as a contact: its number is one of the numbers then.
    held.one_contact(entry(stranger, &name));
    let known = told(&mut held);
    for contact in [1, stranger] {
        assert!(warns(&known, Whose::Contact, of(&known.contacts, contact)));
    }
}

#[test]
fn a_request_with_the_letters_of_the_number_of_a_contact_behind_a_name_is_found() {
    let friend = with_letters();
    let name = format!("Ada {}", first_group(friend));
    let mut held = names(vec![entry(friend, "Ada")]);
    held.requests = vec![entry(1, &name)];
    let known = told(&mut held);
    assert!(warns(&known, Whose::Request, of(&known.requests, 1)));
}

#[test]
fn a_request_and_a_search_result_change_no_text_of_a_contact() {
    let stranger = with_letters();
    let behind = format!("Ada {}", first_group(stranger));
    let mut held = names(vec![entry(1, &behind), entry(2, "Ada")]);
    let before = told(&mut held);
    assert!(!warns(&before, Whose::Contact, of(&before.contacts, 1)));
    held.requests = vec![entry(stranger, "Ada")];
    held.found = vec![entry(stranger, "ada")];
    let after = told(&mut held);
    assert_eq!(after.contacts, before.contacts);
    assert_eq!(after.own, before.own);
    assert!(after.version > before.version);
}

#[test]
fn a_contact_that_comes_or_goes_makes_every_text_again() {
    let friend = with_letters();
    let behind = format!("Ada {}", first_group(friend));
    let mut held = names(vec![entry(1, &behind), entry(2, "Ada")]);
    let before = told(&mut held);
    held.one_contact(entry(friend, "Bruno"));
    let with = told(&mut held);
    assert!(warns(&with, Whose::Contact, of(&with.contacts, 1)));
    held.no_contact(key_of(&account(friend)));
    let without = told(&mut held);
    assert_eq!(without.contacts, before.contacts);
}

#[test]
fn a_new_name_of_a_contact_changes_that_contact_only() {
    let mut held = names(vec![entry(1, "Ada"), entry(2, "Bruno")]);
    let before = told(&mut held);
    held.one_contact(aliased(2, "Ada", "Bruno"));
    let after = told(&mut held);
    assert_eq!(of(&after.contacts, 1), of(&before.contacts, 1));
    let renamed = of(&after.contacts, 2);
    assert_eq!(renamed.shown, chosen("Ada"));
    let chosen = renamed.chosen.as_ref();
    assert_eq!(chosen, Some(&of(&before.contacts, 2).texts));
    assert!(warns(&after, Whose::Contact, renamed));
}

#[test]
fn a_name_that_is_the_number_of_the_account_has_a_text_like_any_other() {
    // The name of a contact that nobody named, and of one whose signed name was
    // refused, is its account number.
    let number = CheckCode::of(&account(1)).to_display_text();
    let known = told(&mut names(vec![entry(1, &number), entry(2, &number)]));
    let one = of(&known.contacts, 1);
    assert_eq!(one.number.text(), number);
    assert!(!one.texts.for_mark().is_empty() && !one.texts.for_warning().is_empty());
}

#[test]
fn nothing_is_told_while_nothing_changed() {
    let mut held = names(vec![entry(1, "Ada")]);
    let first = told(&mut held);
    assert_eq!((first.version, first.whole), (1, true));
    assert_eq!(held.news(), None);
    held.one_contact(entry(1, "Ada"));
    held.no_contact(key_of(&account(7)));
    assert_eq!(held.news(), None);
    held.every_contact(vec![entry(1, "Ada")], false);
    let second = told(&mut held);
    assert_eq!((second.version, second.whole), (2, false));
}

#[test]
fn a_failed_read_after_a_good_one_keeps_the_names_and_their_warning() {
    let mut held = names(vec![entry(1, "Ada"), entry(2, "Ada")]);
    let before = told(&mut held);
    held.every_failed();
    let after = told(&mut held);
    assert!(!after.whole);
    assert_eq!(after.contacts, before.contacts);
    assert!(warns(&after, Whose::Contact, of(&after.contacts, 1)));

    // With no read before it nothing is known.
    let mut nothing = names(Vec::new());
    nothing.every_failed();
    let known = told(&mut nothing);
    assert_eq!((known.whole, known.contacts.len()), (false, 0));
}

#[test]
fn all_contacts_are_read_again_only_while_one_is_missing_and_once_a_minute() {
    let seconds = |count| Some(Duration::from_secs(count));
    for since in [None, seconds(0), seconds(60), seconds(86_400)] {
        assert!(!all_are_due(true, since), "{since:?}");
    }
    for (since, due) in [
        (seconds(0), false),
        (seconds(59), false),
        (seconds(60), true),
        (seconds(61), true),
        (None, true),
    ] {
        assert_eq!(all_are_due(false, since), due, "{since:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_failed_read_of_all_contacts_is_tried_again_with_no_change() {
    let end = Instant::now();
    let next = |held: &mut Names| {
        held.all_read = Some(end);
        held.next_try()
    };
    let both = || vec![entry(1, "Ada"), entry(2, "Ada")];
    let mut held = Names::default();
    assert_eq!(held.next_try(), None);
    held.every_failed();
    assert_eq!(next(&mut held), Some(end + Duration::from_secs(60)));

    // A change that is read alone does not push the try away.
    held.one_contact(entry(1, "Ada"));
    held.read_again(key_of(&account(2)), Listed::NotKnown);
    assert_eq!(held.next_try(), Some(end + ALL_REST));

    // The try succeeds: the names are compared, and no other try follows.
    held.every_contact(both(), true);
    assert_eq!(next(&mut held), None);
    let known = told(&mut held);
    assert!(warns(&known, Whose::Contact, of(&known.contacts, 1)));

    // A contact that was left out, or that cannot be read, starts no try.
    held.every_contact(both(), false);
    assert_eq!(next(&mut held), None);
    held.read_again(key_of(&account(1)), Listed::NotKnown);
    assert_eq!(next(&mut held), None);
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_a_change_ends_when_the_next_try_is_due() {
    let start = Instant::now();
    let change = |after| async move {
        tokio::time::sleep_until(start + Duration::from_secs(after)).await;
        after
    };
    let due = Some(start + ALL_REST);
    assert_eq!(before(due, change(59)).await, Ok(59));
    assert!(before(due, change(120)).await.is_err());
    assert_eq!(start.elapsed(), ALL_REST);
    assert_eq!(before(None, change(120)).await, Ok(120));
}

#[test]
fn one_contact_that_cannot_be_read_again_keeps_its_name_and_the_warning() {
    let mut held = names(vec![entry(1, "Ada"), entry(2, "Ada")]);
    let before = told(&mut held);
    let one = key_of(&account(1));
    held.read_again(one, Listed::NotKnown);
    let after = told(&mut held);
    assert!(before.whole && !after.whole);
    assert_eq!(after.contacts, before.contacts);
    assert_eq!(after.numbers, before.numbers);
    assert!(warns(&after, Whose::Contact, of(&after.contacts, 1)));

    // One that is read changes that contact, and the others are still not whole.
    held.read_again(one, Listed::Row(entry(1, "Bruno")));
    let named = told(&mut held);
    assert!(!named.whole);
    assert!(!warns(&named, Whose::Contact, of(&named.contacts, 1)));
    held.read_again(one, Listed::No);
    assert_eq!(told(&mut held).contacts.len(), 1);
}

#[test]
fn the_count_of_the_numbers_changes_with_a_contact_and_not_with_a_name() {
    let mut held = names(vec![entry(1, "Ada"), entry(2, "Bruno")]);
    let first = told(&mut held).numbers;
    held.one_contact(entry(2, "Ada"));
    held.requests = vec![entry(9, "Ada")];
    assert_eq!(told(&mut held).numbers, first);
    held.every_contact(vec![entry(1, "Ada"), entry(2, "Bruno")], true);
    assert_eq!(told(&mut held).numbers, first);
    held.one_contact(entry(3, "Bruno"));
    let more = told(&mut held).numbers;
    held.every_contact(vec![entry(1, "Ada")], false);
    let fewer = told(&mut held).numbers;
    assert!(first < more && more < fewer);
}

#[test]
fn the_own_name_is_the_display_name_else_the_username_else_none() {
    let mut held = names(Vec::new());
    let person = |name: Option<&str>, username: Option<&str>| Me {
        account: key_of(&account(OWN)),
        name: name.map(chosen),
        username: username.map(|name| own_name(name, Findable::NotPublished)),
        ..me("", "")
    };
    for (me, shown) in [
        (person(Some("Sam Rivera"), Some("sam")), Some("Sam Rivera")),
        (person(None, Some("sam")), Some("sam")),
        (person(None, None), None),
    ] {
        held.own_is(&me);
        let own = told(&mut held).own;
        assert_eq!(own.map(|own| own.shown), shown.map(chosen));
    }
}

#[test]
fn printed_texts_show_how_many_they_are_and_no_letter() {
    let known = told(&mut names(vec![aliased(1, "Mum", "Zoraida")]));
    let one = of(&known.contacts, 1);
    let printed = format!("{:?} {:?}", one.texts, one.chosen);
    assert!(!printed.to_lowercase().contains("mum"), "{printed}");
    assert!(!printed.to_lowercase().contains("zora"), "{printed}");
}
