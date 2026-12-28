// SPDX-License-Identifier: AGPL-3.0-only
//! Who is shown by a name like whose, how long the mark is, and what is only
//! marked and never warned of. The texts are those of the double: a name in
//! lower case, 8 letters of it for the mark and 16 for a warning.

use std::sync::Arc;

use super::conversation::listed;
use super::{moved, user};
use crate::model::shell::{
    AddFlow, AddPhase, Check, Names, Shell, ShellEvent, UserEvent, Way, Whose,
};
use crate::port::chat::{ChatEvent, ContactLine, ContactName, ContactsCursor, KnownNames};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::{
    account_number as number_of, added, contact, key, named, names_of,
};

/// A name the person of an account chose.
fn chosen(name: &str) -> ContactName {
    ContactName::chosen(name.to_owned())
}

/// The names of the contacts `rows`, as the newest of `version` reads.
pub(super) fn known(version: u64, rows: &[ContactLine]) -> KnownNames {
    KnownNames {
        version,
        ..(*names_of(rows)).clone()
    }
}

/// The names `known`, beside a contact that cannot be read.
pub(super) fn not_whole(known: KnownNames) -> KnownNames {
    KnownNames {
        whole: false,
        ..known
    }
}

/// The names of the contacts `rows`, as the shell compares them.
fn names(rows: &[ContactLine]) -> Names {
    Names::of(known(1, rows).into())
}

/// The contact `byte` with the alias `alias` over the name `name`.
fn aliased(byte: u8, alias: &str, name: &str) -> ContactLine {
    ContactLine {
        chosen: Some(chosen(name)),
        ..contact(byte, alias)
    }
}

/// The contact `byte`, "Ada", with the account number `number`.
fn numbered(byte: u8, number: &str) -> ContactLine {
    ContactLine {
        number: account_number(number),
        ..contact(byte, "Ada")
    }
}

/// The groups of the mark of `row`, and whether they are the whole number.
fn mark(names: &Names, row: &ContactLine) -> Option<(String, bool)> {
    let mark = names.mark(row)?;
    Some((mark.text().to_owned(), mark.is_whole()))
}

/// The start `groups` of a number.
#[expect(clippy::unnecessary_wraps, reason = "it stands beside an answer")]
fn start(groups: &str) -> Option<(String, bool)> {
    Some((groups.to_owned(), false))
}

#[test]
fn both_of_two_contacts_with_one_name_are_marked_and_no_other() {
    let rows = [contact(1, "Ada"), contact(2, "ada"), contact(3, "Bruno")];
    let both = names(&rows);
    assert_eq!(mark(&both, &rows[0]), start("0101"));
    assert_eq!(mark(&both, &rows[1]), start("0202"));
    assert_eq!(mark(&both, &rows[2]), None);
    for (row, warns) in rows.iter().zip([true, true, false]) {
        assert_eq!(both.warns(Whose::Contact, row.account, &row.name), warns);
    }
    // The mark goes when one of them leaves.
    let one = names(&rows[..1]);
    assert_eq!(mark(&one, &rows[0]), None);
    assert!(!one.warns(Whose::Contact, key(1), &rows[0].name));
}

#[test]
fn two_contacts_with_a_reserved_name_keep_the_mark_and_the_warning() {
    let support = |byte, imitates| ContactLine {
        name: ContactName::of_another("Support".to_owned(), imitates),
        ..contact(byte, "Support")
    };
    let read = [support(1, true), support(2, true)];
    let both = names(&read);
    // The answer on what a name imitates finds no name and hides none.
    for rows in [&read, &[support(1, false), support(2, false)]] {
        for (row, groups) in rows.iter().zip(["0101", "0202"]) {
            assert_eq!(mark(&both, row), start(groups));
            assert!(both.warns(Whose::Contact, row.account, &row.name));
            assert!(both.warns(Whose::JustAdded, row.account, &row.name));
        }
    }
}

#[test]
fn an_alias_like_the_name_of_another_contact_marks_both() {
    let rows = [aliased(1, "Ada", "Marta"), contact(2, "Ada")];
    let both = names(&rows);
    assert_eq!(mark(&both, &rows[0]), start("0101"));
    assert_eq!(mark(&both, &rows[1]), start("0202"));
}

#[test]
fn names_alike_over_a_short_part_are_marked_and_not_warned_of() {
    let rows = [contact(1, "Alejandro Ruiz"), contact(2, "Alejandro Vega")];
    let both = names(&rows);
    for row in &rows {
        assert!(both.mark(row).is_some());
        assert!(!both.warns(Whose::Contact, row.account, &row.name));
    }
}

#[test]
fn a_mark_grows_by_whole_groups_until_it_differs() {
    // Letters that are read for one another count as one: 5 and S, 8 and B,
    // 2 and Z.
    let numbers = [
        "K7Q5 AAAA 0000 0000",
        "K7QS BAAA 0000 0000",
        "K7QS 8AAB 0000 0000",
        "M000 0000 0000 0000",
        "M000 0000 0000 000Z",
        "M000 0000 0000 0002",
        "T000 0000 0000 0000",
    ];
    let bytes = 1..;
    let rows: Vec<ContactLine> = bytes
        .zip(numbers)
        .map(|(byte, number)| numbered(byte, number))
        .collect();
    let all = names(&rows);
    let marks: Vec<_> = rows.iter().map(|row| mark(&all, row)).collect();
    let whole = |number: &str| Some((number.to_owned(), true));
    assert_eq!(
        marks,
        [
            start("K7Q5 AAAA"),
            start("K7QS BAAA"),
            start("K7QS 8AAB"),
            whole("M000 0000 0000 0000"),
            whole("M000 0000 0000 000Z"),
            whole("M000 0000 0000 0002"),
            start("T000"),
        ]
    );
}

#[test]
fn a_stranger_or_the_own_account_with_the_name_of_a_contact_marks_it_and_warns_of_nothing() {
    let ada = contact(1, "Ada");
    let alone = known(1, std::slice::from_ref(&ada));
    let stranger = || named(key(9), &number_of(9), &chosen("Ada"));
    let with_request = KnownNames {
        requests: vec![stranger()],
        ..alone.clone()
    };
    let with_own = KnownNames {
        own: Some(stranger()),
        ..alone.clone()
    };
    for known in [with_request, with_own] {
        let names = Names::of(known.into());
        assert_eq!(mark(&names, &ada), start("0101"));
        assert!(!names.warns(Whose::Contact, ada.account, &ada.name));
    }
    // An account that a search found is no reason for a mark either.
    let with_found = KnownNames {
        found: vec![stranger()],
        ..alone
    };
    let names = Names::of(with_found.into());
    assert_eq!(mark(&names, &ada), None);
    assert!(!names.warns(Whose::Contact, ada.account, &ada.name));
}

#[test]
fn an_account_is_never_compared_with_itself() {
    let ada = contact(1, "Ada");
    let itself = || named(key(1), &number_of(1), &chosen("Ada"));
    let names = Names::of(
        KnownNames {
            requests: vec![itself()],
            found: vec![itself()],
            ..known(1, std::slice::from_ref(&ada))
        }
        .into(),
    );
    assert_eq!(mark(&names, &ada), None);
    for whose in [
        Whose::Contact,
        Whose::JustAdded,
        Whose::Request,
        Whose::Found,
    ] {
        assert!(!names.warns(whose, key(1), &ada.name), "{whose:?}");
    }
}

#[test]
fn a_request_and_a_search_result_are_warned_of_beside_a_contact() {
    let with_contact = KnownNames {
        requests: vec![
            named(key(8), &number_of(8), &chosen("Ada")),
            named(key(9), &number_of(9), &chosen("Ada")),
        ],
        found: vec![named(key(7), &number_of(7), &chosen("bruno"))],
        ..known(1, &[contact(1, "Ada")])
    };
    let names = Names::of(with_contact.clone().into());
    assert!(names.warns(Whose::Request, key(8), &chosen("Ada")));
    // No contact is named Bruno.
    assert!(!names.warns(Whose::Found, key(7), &chosen("bruno")));
    // Two strangers with one name are no reason for a warning.
    let strangers = KnownNames {
        contacts: Vec::new(),
        ..with_contact
    };
    let names = Names::of(strangers.into());
    assert!(!names.warns(Whose::Request, key(8), &chosen("Ada")));
}

#[test]
fn the_name_under_an_alias_counts_beside_an_account_with_no_alias_yet() {
    let rows = [aliased(1, "Mum", "Ada"), contact(2, "Ada")];
    let known = KnownNames {
        requests: vec![named(key(8), &number_of(8), &chosen("Ada"))],
        found: vec![named(key(7), &number_of(7), &chosen("ada"))],
        ..known(1, &rows[..1])
    };
    let names_with = Names::of(known.into());
    assert!(names_with.warns(Whose::Request, key(8), &chosen("Ada")));
    assert!(names_with.warns(Whose::Found, key(7), &chosen("ada")));
    // The contact has another name on the screen, so nothing is said of it.
    assert_eq!(mark(&names_with, &rows[0]), None);

    let both = names(&rows);
    assert!(both.warns(Whose::JustAdded, key(2), &rows[1].name));
    for row in &rows {
        assert_eq!(mark(&both, row), None);
        assert!(!both.warns(Whose::Contact, row.account, &row.name));
    }
}

#[test]
fn a_contact_added_by_card_beside_a_name_under_an_alias_says_so() {
    let mut shell = listed();
    shell.contacts.rows = vec![aliased(1, "Mum", "Ada")];
    let card = added(2, "Ada");
    let rows = [shell.contacts.rows[0].clone(), card.contact.clone()];
    shell.add = Some(AddFlow {
        way: Way::Card,
        phase: AddPhase::Added {
            added: card,
            check: Check::Idle,
        },
        compared: false,
    });
    assert!(!shell.added_shares_a_name());
    let news = ChatEvent::NamesChanged(known(1, &rows).into());
    moved(&mut shell, ShellEvent::Runtime(news));
    assert!(shell.added_shares_a_name());
}

#[test]
fn a_contact_that_cannot_be_read_gives_every_row_two_groups_and_takes_no_warning_away() {
    let rows = [contact(1, "Ada"), contact(2, "Ada"), contact(3, "Bruno")];
    let names = Names::of(not_whole(known(1, &rows)).into());
    let expected = [
        ("0101 0101", true),
        ("0202 0202", true),
        ("0303 0303", false),
    ];
    for (row, (groups, warns)) in rows.iter().zip(expected) {
        assert_eq!(mark(&names, row), start(groups));
        assert_eq!(names.warns(Whose::Contact, row.account, &row.name), warns);
    }
}

#[test]
fn before_any_name_is_known_every_row_has_two_groups_and_nothing_is_said() {
    let rows = [contact(1, "Ada"), contact(2, "Ada")];
    for names in [Names::unread(), Names::of(Arc::default())] {
        for (row, groups) in rows.iter().zip(["0101 0101", "0202 0202"]) {
            assert_eq!(mark(&names, row), start(groups));
            assert!(!names.warns(Whose::Contact, row.account, &row.name));
        }
    }
}

#[test]
fn a_row_with_another_name_than_the_known_one_has_two_groups_or_more() {
    let two = names(&[contact(1, "Ada"), contact(2, "Bruno")]);
    assert_eq!(mark(&two, &contact(1, "Marta")), start("0101 0101"));
    assert_eq!(mark(&two, &contact(9, "Zoe")), start("0909 0909"));
    assert!(!two.warns(Whose::Contact, key(1), &chosen("Marta")));

    // The mark that is known to be needed is never made shorter.
    let long = [
        numbered(1, "K7Q2 M9XD 3F6T HW48"),
        numbered(2, "K7Q2 M9XD 4F6T HW48"),
    ];
    let renamed = ContactLine {
        name: chosen("Marta"),
        ..long[0].clone()
    };
    assert_eq!(mark(&names(&long), &renamed), start("K7Q2 M9XD 3F6T"));
}

#[test]
fn the_newer_of_two_answers_stays() {
    let old = [contact(1, "Ada")];
    let new = [contact(1, "Ada"), contact(2, "Ada")];
    let newer = Names::of(known(2, &new).into());
    let kept = newer.clone().or_newer(known(1, &old).into());
    assert_eq!(kept, newer);
    let first = Names::unread().or_newer(known(1, &old).into());
    assert_eq!(first, Names::of(known(1, &old).into()));
    assert_eq!(first.or_newer(known(2, &new).into()), newer);
}

/// The names of the marks of the rows of the column of `shell`.
fn marked(shell: &Shell) -> Vec<(ContactName, Option<String>)> {
    let rows = shell.column().rows.into_iter();
    rows.map(|row| {
        let mark = row.mark.map(|mark| mark.text().to_owned());
        (row.contact.name, mark)
    })
    .collect()
}

#[test]
fn a_contact_on_a_page_not_read_marks_the_one_that_is_shown() {
    let mut shell = listed();
    shell.contacts.more = Some(ContactsCursor::new(1));
    let mut every = shell.contacts.rows.clone();
    every.push(contact(77, "Ada"));
    let news = ChatEvent::NamesChanged(known(1, &every).into());
    moved(&mut shell, ShellEvent::Runtime(news));
    let mark = Some("0101".to_owned());
    assert_eq!(
        marked(&shell),
        [(chosen("Ada"), mark), (chosen("Bruno"), None)]
    );
}

#[test]
fn a_lock_forgets_every_name() {
    let mut shell = listed();
    let news = ChatEvent::NamesChanged(known(1, &shell.contacts.rows).into());
    moved(&mut shell, ShellEvent::Runtime(news));
    assert_ne!(shell.names, Names::unread());
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(shell.names, Names::unread());
}
