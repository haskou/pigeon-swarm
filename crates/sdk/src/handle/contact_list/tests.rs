// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the contact list on values, with no profile: the name a row shows, the order of
//! the rows, the cut of a page and the cursor a page refuses. The accounts are the ones of the
//! test mothers; the read of a real profile is in `handle/tests/contact_list.rs`.

use pigeon_crypto::{account::AccountId as CryptoAccountId, mothers};
use pigeon_proto::identity_records::is_control_character;
use pigeon_store::correspondents::AcceptedBy;

use super::{
    ContactAddedBy, ContactHasWritten, ContactListCursor, ContactListPage, ContactRow,
    ContactTrustState, Revisions, draws_nothing,
};
use crate::{
    ContactTrust,
    handle::{ContactListPageSize, HandleError, LocalContactName},
    messenger::{ContactListing, ListedContact},
    profile::directory::AcceptedContact,
    text_display::lowercase_hex,
};

/// The number of the owner thread of these tests.
const OWNER: u64 = 7;

/// The five accounts of the test mothers, ascending by their bytes.
fn accounts() -> [CryptoAccountId; 5] {
    let mut accounts = [
        *mothers::account_keys_a().unwrap().account_id(),
        *mothers::account_keys_b().unwrap().account_id(),
        *mothers::account_keys_c().unwrap().account_id(),
        *mothers::account_keys_d().unwrap().account_id(),
        *mothers::account_keys_e().unwrap().account_id(),
    ];
    accounts.sort_by_key(|account| *account.as_bytes());
    accounts
}

fn listed(account_id: CryptoAccountId, name: Option<&str>) -> ListedContact {
    ListedContact {
        account_id,
        display_name: name.map(str::to_owned),
        local_name: None,
        username: None,
        trust: ContactTrust::default(),
        accepted: AcceptedContact {
            by: AcceptedBy::NotKnown,
            heard_from: false,
        },
    }
}

/// As [`listed`], for a contact the user gave the name `local_name`.
fn listed_as(account_id: CryptoAccountId, name: &str, local_name: &str) -> ListedContact {
    ListedContact {
        local_name: Some(local_name.to_owned()),
        ..listed(account_id, Some(name))
    }
}

/// The page of `contacts`, all of it, in the order of the list.
fn page_of(contacts: Vec<ListedContact>) -> ContactListPage {
    ContactListPage::of(
        ContactListing {
            contacts,
            unreadable: 0,
        },
        None,
        size(5),
        &mut Revisions::new(OWNER),
    )
    .unwrap()
}

/// A listing of one contact per name, each of another account, in the order given.
fn listing(names: &[&str]) -> ContactListing {
    ContactListing {
        contacts: names
            .iter()
            .zip(accounts())
            .map(|(name, account)| listed(account, Some(name)))
            .collect(),
        unreadable: 0,
    }
}

fn size(rows: usize) -> ContactListPageSize {
    ContactListPageSize::new(rows).unwrap()
}

/// The page of the contacts `names` that starts at `position` in their order, as a walk that
/// read that list before asks for it: the cursor is one of the revision of that order.
fn page(names: &[&str], position: Option<usize>, rows: usize) -> ContactListPage {
    let mut revisions = Revisions::new(OWNER);
    let _first_read = ContactListPage::of(listing(names), None, size(rows), &mut revisions);
    let cursor = position.map(|position| ContactListCursor {
        revision: revisions.current(),
        position,
    });
    ContactListPage::of(listing(names), cursor, size(rows), &mut revisions).unwrap()
}

fn names(page: &ContactListPage) -> Vec<&str> {
    page.rows().iter().map(ContactRow::name).collect()
}

/// The position the next page of `page` starts at.
fn next_position(page: &ContactListPage) -> Option<usize> {
    page.next_cursor().map(|cursor| cursor.position)
}

#[test]
fn a_contact_with_no_trust_record_is_not_verified() {
    assert_eq!(
        ContactTrustState::of(ContactTrust::default()),
        ContactTrustState::NotVerified
    );
}

#[test]
fn a_display_name_is_shown_as_it_is_written() {
    let account = accounts()[0];

    let row = ContactRow::of(listed(account, Some(" Bob  the\u{202e}Builder ")));

    assert_eq!(row.name(), " Bob  the\u{202e}Builder ");
    assert!(row.has_display_name());
    assert_eq!(row.account_id().as_bytes(), account.as_bytes());
    assert_eq!(row.trust(), ContactTrustState::NotVerified);
}

#[test]
fn the_name_of_the_user_is_given_apart_from_the_name_the_contact_chose() {
    let account = accounts()[0];

    let row = ContactRow::of(listed_as(account, "Bob", "Mum"));

    assert_eq!(row.local_name(), Some("Mum"));
    assert_eq!(row.name(), "Bob");
    assert!(row.has_display_name());
    assert_eq!(
        ContactRow::of(listed(account, Some("Bob"))).local_name(),
        None
    );
}

#[test]
fn a_local_name_does_not_make_a_contact_with_no_name_of_its_own_look_named() {
    let row = ContactRow::of(ListedContact {
        local_name: Some("Mum".to_owned()),
        ..listed(accounts()[0], None)
    });

    assert_eq!(row.local_name(), Some("Mum"));
    assert!(!row.has_display_name());
    assert_eq!(row.name(), lowercase_hex(accounts()[0].as_bytes()));
}

#[test]
fn a_row_gives_the_username_the_contact_was_added_by_and_none_for_another_contact() {
    let [first, second, ..] = accounts();

    let by_username = ContactRow::of(ListedContact {
        username: Some("bob.b".to_owned()),
        ..listed(first, None)
    });

    assert_eq!(by_username.username(), Some("bob.b"));
    assert!(!by_username.has_display_name());
    assert_eq!(by_username.name(), lowercase_hex(first.as_bytes()));
    assert_eq!(ContactRow::of(listed(second, None)).username(), None);
}

#[test]
fn a_row_says_how_the_contact_was_added_and_claims_no_silence_it_cannot_know() {
    use ContactHasWritten::{NoneStored, NotKnown, Yes};
    let cases = [
        (true, AcceptedBy::Card, ContactAddedBy::Card, Yes),
        (true, AcceptedBy::Username, ContactAddedBy::Username, Yes),
        (true, AcceptedBy::Request, ContactAddedBy::Request, Yes),
        (true, AcceptedBy::NotKnown, ContactAddedBy::NotKnown, Yes),
        (false, AcceptedBy::Card, ContactAddedBy::Card, NoneStored),
        (
            false,
            AcceptedBy::Username,
            ContactAddedBy::Username,
            NoneStored,
        ),
        (
            false,
            AcceptedBy::Request,
            ContactAddedBy::Request,
            NotKnown,
        ),
        (
            false,
            AcceptedBy::NotKnown,
            ContactAddedBy::NotKnown,
            NotKnown,
        ),
    ];
    for (heard_from, by, added_by, has_written) in cases {
        let row = ContactRow::of(ListedContact {
            accepted: AcceptedContact { by, heard_from },
            ..listed(accounts()[0], None)
        });

        assert_eq!(row.added_by(), added_by);
        assert_eq!(row.has_written(), has_written, "{heard_from}, {by:?}");
    }
}

#[test]
fn the_username_of_a_contact_does_not_change_the_order_of_the_rows() {
    let [first, second, ..] = accounts();

    let page = page_of(vec![
        ListedContact {
            username: Some("aaa".to_owned()),
            ..listed(first, Some("zulu"))
        },
        ListedContact {
            username: Some("zzz".to_owned()),
            ..listed(second, Some("alpha"))
        },
    ]);

    let order: Vec<&str> = page.rows().iter().map(ContactRow::name).collect();
    assert_eq!(order, ["alpha", "zulu"]);
}

#[test]
fn the_rows_are_ordered_by_the_name_of_the_user_when_there_is_one_and_by_the_chosen_name_else() {
    let [first, second, third, ..] = accounts();

    let page = page_of(vec![
        listed_as(first, "alpha", "Zed"),
        listed(second, Some("bravo")),
        listed_as(third, "charlie", "able"),
    ]);

    let order: Vec<&str> = page.rows().iter().map(ContactRow::name).collect();
    assert_eq!(order, ["charlie", "bravo", "alpha"]);
}

#[test]
fn rows_whose_names_of_the_user_are_equal_but_for_case_are_ordered_by_those_names_as_written() {
    let [first, second, ..] = accounts();

    for stored in [
        vec![listed_as(first, "x", "mum"), listed_as(second, "y", "Mum")],
        vec![listed_as(second, "y", "Mum"), listed_as(first, "x", "mum")],
    ] {
        let page = page_of(stored);
        let order: Vec<Option<&str>> = page.rows().iter().map(ContactRow::local_name).collect();
        assert_eq!(order, [Some("Mum"), Some("mum")]);
    }
}

#[test]
fn an_absent_an_empty_and_a_white_space_name_are_shown_as_the_account_id_in_hex() {
    let account = accounts()[0];
    let fallback = lowercase_hex(account.as_bytes());

    for name in [None, Some(""), Some(" "), Some("\u{a0}\u{2003}\u{3000}")] {
        let row = ContactRow::of(listed(account, name));

        assert_eq!(row.name(), fallback, "{name:?}");
        assert!(!row.has_display_name(), "{name:?}");
    }
    assert_eq!(fallback.len(), 64);
    assert_eq!(fallback, fallback.to_lowercase());
}

#[test]
fn a_name_of_only_characters_that_draw_nothing_is_shown_as_the_account_id_in_hex() {
    let account = accounts()[0];
    let fallback = lowercase_hex(account.as_bytes());

    for name in [
        "\u{200b}",
        "\u{2060}",
        "\u{feff}",
        "\u{200e}\u{202e}",
        "\u{ad}",
        "\u{34f}",
        "\u{3164}",
        "\u{115f}\u{1160}\u{ffa0}",
        "\u{2800}",
        "\u{fe0f}",
        "\u{e0020}\u{e007f}",
        " \u{200b}\u{3000}\u{2800} ",
    ] {
        let row = ContactRow::of(listed(account, Some(name)));

        assert_eq!(row.name(), fallback, "{}", name.escape_unicode());
        assert!(!row.has_display_name(), "{}", name.escape_unicode());
    }
}

#[test]
fn a_name_with_one_visible_character_among_ones_that_draw_nothing_is_shown_as_it_is_written() {
    let account = accounts()[0];

    for name in [
        "\u{200b}a\u{2060}",
        "\u{2800}.",
        "\u{202e}\u{5d0}",
        "\u{301}",
    ] {
        let row = ContactRow::of(listed(account, Some(name)));

        assert_eq!(row.name(), name, "{}", name.escape_unicode());
        assert!(row.has_display_name(), "{}", name.escape_unicode());
    }
}

#[test]
fn a_name_that_reads_like_the_account_id_of_another_contact_is_still_told_apart() {
    let [victim, imitator, ..] = accounts();
    let imitation = lowercase_hex(victim.as_bytes());

    let nameless = ContactRow::of(listed(victim, None));
    let imitating = ContactRow::of(listed(imitator, Some(&imitation)));

    assert_eq!(nameless.name(), imitating.name());
    assert!(!nameless.has_display_name());
    assert!(imitating.has_display_name());
}

#[test]
fn the_rows_are_in_the_order_of_their_names_without_regard_to_case() {
    let sorted = page(&["delta", "Bravo", "alpha", "Charlie", "ECHO"], None, 5);

    assert_eq!(
        names(&sorted),
        ["alpha", "Bravo", "Charlie", "delta", "ECHO"]
    );
}

#[test]
fn names_that_differ_only_in_case_are_in_the_order_of_their_code_points() {
    for stored in [["bob", "BOB", "Bob"], ["Bob", "bob", "BOB"]] {
        assert_eq!(names(&page(&stored, None, 3)), ["BOB", "Bob", "bob"]);
    }
}

#[test]
fn the_order_is_the_one_of_the_lower_cased_code_points_with_no_collation_and_no_normalization() {
    // `\u{c4}` lower-cases to `\u{e4}`, which is above `z`: no table puts it beside `a`. The
    // composed `\u{e9}` and `e` with a combining accent are two names.
    let sorted = page(
        &["\u{e4}rger", "zebra", "\u{c4}rger", "\u{e9}", "e\u{301}"],
        None,
        5,
    );

    assert_eq!(
        names(&sorted),
        ["e\u{301}", "zebra", "\u{c4}rger", "\u{e4}rger", "\u{e9}"]
    );
}

#[test]
fn the_lower_case_of_the_order_is_the_one_of_unicode_and_not_only_of_ascii() {
    // Lower-cased, `\u{c4}b` is `\u{e4}b`, after `\u{e4}a`. A mapping of ASCII alone leaves
    // `\u{c4}` below `\u{e4}` and gives the other order.
    for stored in [["\u{c4}b", "\u{e4}a"], ["\u{e4}a", "\u{c4}b"]] {
        assert_eq!(names(&page(&stored, None, 2)), ["\u{e4}a", "\u{c4}b"]);
    }
}

#[test]
fn the_names_are_compared_in_lower_case_and_not_in_upper_case() {
    // `_` is between the upper-case and the lower-case letters of ASCII: before `a`, after `A`.
    for stored in [["a", "_x"], ["_x", "a"]] {
        assert_eq!(names(&page(&stored, None, 2)), ["_x", "a"]);
    }
}

#[test]
fn contacts_of_one_name_are_in_the_order_of_their_account_ids() {
    let [first, second, third, ..] = accounts();

    for stored in [[first, second, third], [third, first, second]] {
        let sorted = ContactListPage::of(
            ContactListing {
                contacts: stored
                    .into_iter()
                    .map(|account| listed(account, Some("Sam")))
                    .collect(),
                unreadable: 0,
            },
            None,
            size(3),
            &mut Revisions::new(OWNER),
        )
        .unwrap();

        let order: Vec<[u8; 32]> = sorted
            .rows()
            .iter()
            .map(|row| *row.account_id().as_bytes())
            .collect();
        assert_eq!(
            order,
            [*first.as_bytes(), *second.as_bytes(), *third.as_bytes()]
        );
    }
}

#[test]
fn the_pages_hold_the_rows_once_and_only_the_last_has_no_cursor() {
    let stored = ["e", "d", "c", "b", "a"];

    let first = page(&stored, None, 2);
    let second = page(&stored, Some(2), 2);
    let third = page(&stored, Some(4), 2);

    assert_eq!(names(&first), ["a", "b"]);
    assert_eq!(next_position(&first), Some(2));
    assert_eq!(names(&second), ["c", "d"]);
    assert_eq!(next_position(&second), Some(4));
    assert_eq!(names(&third), ["e"]);
    assert_eq!(third.next_cursor(), None);
}

#[test]
fn a_page_that_ends_with_the_last_row_has_no_cursor() {
    let stored = ["a", "b", "c", "d"];

    let whole = page(&stored, None, 4);
    let larger = page(&stored, None, 100);
    let last = page(&stored, Some(2), 2);
    let before_the_last = page(&stored, None, 3);

    assert_eq!(names(&whole), stored);
    assert_eq!(whole.next_cursor(), None);
    assert_eq!(names(&larger), stored);
    assert_eq!(larger.next_cursor(), None);
    assert_eq!(names(&last), ["c", "d"]);
    assert_eq!(last.next_cursor(), None);
    assert_eq!(names(&before_the_last), ["a", "b", "c"]);
    assert_eq!(next_position(&before_the_last), Some(3));
}

#[test]
fn a_cursor_at_the_first_row_reads_as_no_cursor() {
    let stored = ["a", "b", "c"];

    let from_zero = page(&stored, Some(0), 2);

    assert_eq!(names(&from_zero), ["a", "b"]);
    assert_eq!(next_position(&from_zero), Some(2));
}

#[test]
fn a_position_at_or_past_the_end_is_an_empty_page_with_no_cursor() {
    // No page gives such a cursor; the cut of a page must still not trust the position.
    let stored = ["a", "b", "c"];

    for position in [3, 4, 100, usize::MAX] {
        let past = page(&stored, Some(position), 2);

        assert!(past.rows().is_empty(), "{position}");
        assert_eq!(past.next_cursor(), None, "{position}");
    }
}

#[test]
fn a_list_with_no_contact_is_an_empty_page_with_no_cursor() {
    let empty = page(&[], None, 50);

    assert!(empty.rows().is_empty());
    assert_eq!(empty.next_cursor(), None);
    assert_eq!(empty.unreadable(), 0);
}

#[test]
fn every_page_carries_the_count_of_the_contacts_the_list_leaves_out() {
    let mut revisions = Revisions::new(OWNER);
    let mut read = |cursor| {
        ContactListPage::of(
            ContactListing {
                unreadable: 4,
                ..listing(&["a", "b"])
            },
            cursor,
            size(1),
            &mut revisions,
        )
        .unwrap()
    };

    let first = read(None);
    let second = read(first.next_cursor());

    assert_eq!(first.unreadable(), 4);
    assert_eq!(second.unreadable(), 4);
}

/// The contacts `names` read as the list of one owner thread, from `cursor` on, two rows a page.
fn read(
    revisions: &mut Revisions,
    names: &[&str],
    cursor: Option<ContactListCursor>,
) -> Result<ContactListPage, HandleError> {
    ContactListPage::of(listing(names), cursor, size(2), revisions)
}

#[test]
fn a_cursor_holds_while_the_order_of_the_accounts_is_the_one_it_was_made_at() {
    let mut revisions = Revisions::new(OWNER);
    let first = read(&mut revisions, &["a", "b", "c"], None).unwrap();

    let second = read(&mut revisions, &["a", "b", "c"], first.next_cursor()).unwrap();

    assert_eq!(names(&second), ["c"]);
}

#[test]
fn a_name_that_changes_and_moves_no_row_keeps_the_cursor_and_is_shown_by_the_next_page() {
    let mut revisions = Revisions::new(OWNER);
    let first = read(&mut revisions, &["a", "b", "c"], None).unwrap();

    let second = read(&mut revisions, &["a", "b", "cc"], first.next_cursor()).unwrap();

    assert_eq!(names(&second), ["cc"]);
}

#[test]
fn a_name_that_changes_and_moves_a_row_refuses_the_cursor_of_the_order_before() {
    let mut revisions = Revisions::new(OWNER);
    let first = read(&mut revisions, &["a", "b", "c"], None).unwrap();

    // The first account is now the last row: the position 2 would skip `c` and give `z` again.
    let second = read(&mut revisions, &["z", "b", "c"], first.next_cursor());

    assert!(matches!(second, Err(HandleError::ContactListChanged)));
}

#[test]
fn a_refused_cursor_stays_refused_and_the_first_page_gives_one_that_holds() {
    let mut revisions = Revisions::new(OWNER);
    let stale = read(&mut revisions, &["a", "b", "c"], None)
        .unwrap()
        .next_cursor();
    let changed = ["a", "b", "c", "d", "e"];
    assert!(read(&mut revisions, &changed, stale).is_err());

    let again = read(&mut revisions, &changed, stale);
    let first = read(&mut revisions, &changed, None).unwrap();
    let second = read(&mut revisions, &changed, first.next_cursor()).unwrap();

    assert!(matches!(again, Err(HandleError::ContactListChanged)));
    assert_eq!(names(&second), ["c", "d"]);
}

#[test]
fn besides_white_space_the_controls_the_default_ignorable_code_points_and_the_braille_blank_draw_nothing()
 {
    let besides_white_space = ('\0'..=char::MAX)
        .filter(|character| draws_nothing(*character) && !character.is_whitespace())
        .count();

    // `Default_Ignorable_Code_Point` of Unicode 18.0 has 4174 code points, none of them white
    // space; 59 of the 65 control characters are no white space; the one more is U+2800.
    assert_eq!(besides_white_space, 4174 + 59 + 1);
    assert!(draws_nothing('\u{2800}'));
    for control in ['\0', '\u{7}', '\u{1b}', '\u{7f}', '\u{9f}'] {
        assert!(draws_nothing(control), "{}", control.escape_unicode());
    }
}

#[test]
fn a_control_character_that_draws_nothing_changes_no_name_since_no_name_can_hold_one() {
    let mut seen = 0;
    for control in ('\0'..=char::MAX).filter(|character| character.is_control()) {
        // The rule of a display name, checked before it is signed and when it is read.
        assert!(is_control_character(control), "{control:?}");
        // A name the user gives a contact.
        assert!(
            LocalContactName::new(&format!("a{control}")).is_err(),
            "{control:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 65);
}

#[test]
fn the_rows_of_a_page_move_out_in_its_order() {
    let rows = page(&["b", "a", "c"], Some(1), 2).into_rows();

    let moved: Vec<&str> = rows.iter().map(ContactRow::name).collect();
    assert_eq!(moved, ["b", "c"]);
}
