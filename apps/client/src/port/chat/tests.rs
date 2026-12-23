// SPDX-License-Identifier: AGPL-3.0-only
//! The value types of the chat port: a stray `{:?}` prints no name, no
//! message, no username and no account.

use super::{
    AccountHex, AccountKey, CardText, ChatEvent, ContactName, Findable, GROUP_DIGITS, Me,
    MessageText, NUMBER_GROUPS, PastedCard, RequestLine, RequestList, RequestTrust, RowKey,
    SafetyNumber, SearchText, Trust, TypedNumber,
};
use crate::port::doubles::chat::own_name;

/// A text that must never come out of a `Debug`.
const PLANTED: &str = "planted-secret-words";

#[test]
fn the_debug_of_a_message_prints_its_length_only() {
    let shown = format!("{:?}", MessageText::new(PLANTED.to_owned()));
    assert!(!shown.contains(PLANTED), "{shown}");
    assert!(shown.contains(&PLANTED.len().to_string()), "{shown}");
}

#[test]
fn the_debug_of_a_name_prints_its_length_only() {
    for name in [
        ContactName::chosen(PLANTED.to_owned()),
        ContactName::unnamed(PLANTED),
    ] {
        let shown = format!("{name:?}");
        assert!(!shown.contains(name.text()), "{shown}");
        assert!(!shown.contains("planted"), "{shown}");
        assert!(shown.contains(&name.text().len().to_string()), "{shown}");
    }
}

#[test]
fn the_debug_of_the_own_person_prints_no_name_and_no_username() {
    let me = Me {
        account: AccountKey::new([0xAB; 32]),
        hex: AccountHex::new("ab".repeat(32)),
        name: Some(ContactName::chosen(PLANTED.to_owned())),
        username: Some(own_name(&format!("{PLANTED}-user"), Findable::ByName)),
    };
    let shown = format!("{me:?}");
    assert!(!shown.contains(PLANTED), "{shown}");
}

#[test]
fn a_contact_sees_the_display_name_else_the_published_username_else_the_short_account() {
    let own = |name: Option<&str>, findable| Me {
        account: AccountKey::new([0x0A; 32]),
        hex: AccountHex::new("0a".repeat(32)),
        name: name.map(|name| ContactName::chosen(name.to_owned())),
        username: Some(own_name("sam", findable)),
    };
    let seen = |me: &Me| me.name_for_contacts().text().to_owned();
    assert_eq!(seen(&own(Some("Sam"), Findable::ByName)), "Sam");
    assert_eq!(seen(&own(None, Findable::ByName)), "sam");
    // A display name with no character a reader sees is none, as in a row.
    assert_eq!(seen(&own(Some("\u{200b}"), Findable::ByName)), "sam");
    // Nobody sees a username that is not published.
    let hidden = own(None, Findable::NotPublished);
    assert_eq!(seen(&hidden), "0a0a0a0a…0a0a0a0a");
    assert!(!hidden.name_for_contacts().is_named());
}

#[test]
fn the_debug_of_an_account_prints_no_byte_and_no_digit() {
    let key = AccountKey::new([0xAB; 32]);
    let shown = format!("{key:?}");
    assert!(!shown.contains("171"), "{shown}");
    assert!(!shown.to_lowercase().contains("ab"), "{shown}");
    let hex = AccountHex::new("ab".repeat(32));
    let shown = format!("{hex:?}");
    assert!(!shown.contains("abab"), "{shown}");
}

#[test]
fn the_debug_of_a_message_key_prints_no_byte() {
    let shown = format!("{:?}", RowKey::new([0xAB; 16]));
    assert!(!shown.contains("171"), "{shown}");
    assert!(!shown.to_lowercase().contains("ab"), "{shown}");
}

#[test]
fn the_debug_of_a_request_prints_no_name_no_number_and_no_account() {
    let line = RequestLine {
        account: AccountKey::new([0xAB; 32]),
        number: crate::port::doubles::account_number(PLANTED),
        name: Some(ContactName::chosen(PLANTED.to_owned())),
        first_seen_ms: 5,
        trust: RequestTrust::NotCompared,
    };
    let list = RequestList {
        rows: vec![line.clone()],
        unreadable: 1,
    };
    for shown in [format!("{line:?}"), format!("{list:?}")] {
        assert!(!shown.contains(PLANTED), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
    }
    let event = format!("{:?}", ChatEvent::RequestsChanged);
    assert_eq!(event, "RequestsChanged");
}

#[test]
fn a_request_is_the_same_one_by_its_account_and_the_time_it_was_seen() {
    use crate::port::doubles::chat::request;
    let first = request(1, Some("Marta"), 5);
    assert!(first.same_request(&request(1, None, 5)));
    assert!(!first.same_request(&request(1, Some("Marta"), 6)));
    assert!(!first.same_request(&request(2, Some("Marta"), 5)));
}

#[test]
fn each_stored_trust_is_one_trust_of_a_request() {
    for (stored, trust) in [
        (Trust::Verified, RequestTrust::Compared),
        (Trust::NotVerified, RequestTrust::NotCompared),
        (Trust::KeysChangedVerified, RequestTrust::KeysChanged),
        (Trust::KeysChangedNotVerified, RequestTrust::KeysChanged),
    ] {
        assert_eq!(RequestTrust::of(stored), trust);
    }
}

#[test]
fn a_name_says_whether_the_person_chose_it() {
    assert!(ContactName::chosen("Ana".to_owned()).is_named());
    assert!(!ContactName::unnamed(&"ab".repeat(32)).is_named());
    assert_eq!(ContactName::chosen("Ana".to_owned()).text(), "Ana");
}

#[test]
fn a_key_gives_back_its_bytes() {
    assert_eq!(AccountKey::new([7; 32]).bytes(), &[7; 32]);
}

#[test]
fn the_debug_of_a_typed_or_pasted_text_prints_its_length_only() {
    let shown = [
        format!("{:?}", SearchText::new(PLANTED.to_owned())),
        format!("{:?}", PastedCard::new(PLANTED.to_owned())),
        format!("{:?}", TypedNumber::new(PLANTED.to_owned())),
        format!("{:?}", CardText::new(PLANTED.to_owned())),
    ];
    for shown in shown {
        assert!(!shown.contains(PLANTED), "{shown}");
        assert!(shown.contains(&PLANTED.len().to_string()), "{shown}");
    }
}

#[test]
fn a_typed_text_gives_back_what_was_typed() {
    assert_eq!(SearchText::new("ana".to_owned()).as_text(), "ana");
    assert_eq!(PastedCard::new("02ab".to_owned()).as_text(), "02ab");
}

/// 60 digits, the groups `00000` to `11111` in order.
fn sixty() -> String {
    (0..12)
        .map(|group| (group % 10).to_string().repeat(5))
        .collect()
}

#[test]
fn a_safety_number_is_twelve_groups_of_five_digits() {
    let number = SafetyNumber::from_digits(&sixty()).expect("60 digits");
    assert_eq!(number.groups().len(), NUMBER_GROUPS);
    assert_eq!(number.groups()[0], "00000");
    assert_eq!(number.groups()[11], "11111");
    assert!(
        number
            .groups()
            .iter()
            .all(|group| group.len() == GROUP_DIGITS)
    );
}

#[test]
fn a_safety_number_drops_the_spaces_the_library_writes() {
    let spaced: Vec<String> = sixty()
        .as_bytes()
        .chunks(5)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect();
    assert_eq!(
        SafetyNumber::from_digits(&spaced.join(" ")),
        SafetyNumber::from_digits(&sixty())
    );
}

#[test]
fn anything_but_sixty_digits_is_no_safety_number() {
    let digits = sixty();
    for wrong in [
        String::new(),
        digits[..59].to_owned(),
        format!("{digits}0"),
        format!("{}a", &digits[..59]),
        format!("{}\u{0661}", &digits[..59]),
    ] {
        assert_eq!(SafetyNumber::from_digits(&wrong), None, "{wrong:?}");
    }
}

#[test]
fn a_contact_is_held_only_when_it_has_no_card_it_issued() {
    use crate::port::doubles::chat::{contact, held_only};
    assert!(held_only(1, "Ada").is_held());
    assert!(!contact(1, "Ada").is_held());
}

#[test]
fn an_unnamed_contact_is_shown_by_the_short_form() {
    let hex = format!("05a17c3e{}9b24f6d0", "77".repeat(24));
    let name = ContactName::unnamed(&hex);
    assert_eq!(name.text(), "05a17c3e…9b24f6d0");
    // A name that somebody chose is never cut, also when it looks like an id.
    assert_eq!(ContactName::chosen(hex.clone()).text(), hex);
}
