// SPDX-License-Identifier: AGPL-3.0-only
//! The value types of the chat port: a stray `{:?}` prints no name, no
//! message, no username and no account.

use super::{
    AccountHex, AccountKey, CardText, ChatEvent, ContactName, Findable, GROUP_DIGITS, Me,
    MessageText, NUMBER_GROUPS, PastedCard, RequestLine, RequestList, RequestTrust, RowKey,
    SafetyNumber, SearchText, Trust, TypedNumber, UnreadableKey, signed_name,
};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::own_name;
use crate::text::names::reads_as_account_number;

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
        ContactName::unnamed(&account_number(PLANTED)),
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
fn a_contact_sees_the_display_name_else_the_published_username_else_no_name() {
    let own = |name: Option<&str>, findable| Me {
        account: AccountKey::new([0x0A; 32]),
        hex: AccountHex::new("0a".repeat(32)),
        name: name.map(|name| ContactName::chosen(name.to_owned())),
        username: Some(own_name("sam", findable)),
    };
    let seen = |me: &Me| me.name_for_contacts().map(|name| name.text().to_owned());
    assert_eq!(
        seen(&own(Some("Sam"), Findable::ByName)).as_deref(),
        Some("Sam")
    );
    assert_eq!(seen(&own(None, Findable::ByName)).as_deref(), Some("sam"));
    // A display name with no character a reader sees is none, as in a row.
    assert_eq!(
        seen(&own(Some("\u{200b}"), Findable::ByName)).as_deref(),
        Some("sam")
    );
    // Nobody sees a username that is not published.
    assert_eq!(seen(&own(None, Findable::NotPublished)), None);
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
        number: account_number(PLANTED),
        name: Some(ContactName::chosen(PLANTED.to_owned())),
        first_seen_ms: 5,
        trust: RequestTrust::NotCompared,
    };
    let list = RequestList {
        rows: vec![line.clone()],
        unreadable: 1,
        deletable: vec![UnreadableKey::unique()],
    };
    for shown in [format!("{line:?}"), format!("{list:?}")] {
        assert!(!shown.contains(PLANTED), "{shown}");
        assert!(!shown.contains("171"), "{shown}");
    }
    let from = Some(AccountKey::new([0xAB; 32]));
    let event = format!("{:?}", ChatEvent::RequestsChanged { from });
    assert_eq!(event, "RequestsChanged { from: Some(AccountKey(..)) }");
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
    assert!(!ContactName::unnamed(&account_number("0A1B")).is_named());
    assert_eq!(ContactName::chosen("Ana".to_owned()).text(), "Ana");
}

/// Signed names that read as an account number.
const LIKE_A_NUMBER: [&str; 20] = [
    "JV6E HKKS AQK6 QR9H",
    "jv6e hkks aqk6 qr9h",
    "JV6E-HKKS-AQK6-QR9H",
    "JV6E  HKKS - AQK6 QR9H",
    "Account JV6E HKKS AQK6 QR9H",
    // Zero width space inside a group.
    "JV6E HK\u{200b}KS AQK6 QR9H",
    // Cyrillic A.
    "JV6E HKKS \u{0410}QK6 QR9H",
    // Blanks with a width between the groups: Braille, then the Hangul fillers.
    "JV6E\u{2800}HKKS\u{2800}AQK6\u{2800}QR9H",
    "JV6E\u{115f}HKKS\u{115f}AQK6\u{115f}QR9H",
    "JV6E\u{1160}HKKS\u{1160}AQK6\u{1160}QR9H",
    "JV6E\u{3164}HKKS\u{3164}AQK6\u{3164}QR9H",
    "JV6E\u{ffa0}HKKS\u{ffa0}AQK6\u{ffa0}QR9H",
    // A filler that a font draws with no width, inside a group.
    "JV6E\u{2800}HK\u{3164}KS\u{2800}AQK6\u{2800}QR9H",
    // Fillers of two widths in one name, between the groups and inside them.
    "JV6E\u{3164}HK\u{115f}KS\u{3164}AQK6\u{3164}QR9H",
    "JV6E\u{3164}HK\u{3164}KS\u{3164}AQK6\u{3164}QR9H",
    // Blanks that are thin, or that a font may not draw, inside a group.
    "JV6E HK\u{200a}KS AQK6 QR9H",
    "JV6E HK\u{2009}KS AQK6 QR9H",
    "JV6E HK\u{85}KS AQK6 QR9H",
    "JV6E HKKS AQK6 QR\u{202f}9H",
    // Drawn as the number and an ellipsis where a long name is cut.
    "JV6E HKKS AQK6 QR9HZZZZ",
];

/// A name of another account that imitates nobody.
fn theirs(name: &str) -> ContactName {
    ContactName::of_another(name.to_owned(), false)
}

#[test]
fn a_name_is_found_by_what_it_reads_as_and_not_by_what_it_imitates() {
    let name = |imitates| ContactName::of_another("Support".to_owned(), imitates);
    assert!(name(true).is_the_name(&name(false)));
    assert_ne!(name(true), name(false));
    assert!(!name(true).is_the_name(&theirs("Supporter")));
    let number = account_number("0A1B");
    let written = ContactName::chosen(number.text().to_owned());
    assert!(!written.is_the_name(&ContactName::unnamed(&number)));
}

#[test]
fn a_signed_name_in_the_form_of_an_account_number_is_no_name() {
    let shown: Vec<&str> = LIKE_A_NUMBER
        .into_iter()
        .filter(|name| signed_name(name, theirs).is_some())
        .collect();
    assert_eq!(shown, Vec::<&str>::new());
    // The controls: groups with no digit, or with one only where a cut hides
    // it, three groups, names with a year, groups that an ordinary space makes
    // other ones, no groups, and a name of four words apart by other blanks.
    for name in [
        "Jose Juan Diaz Ruiz",
        "Jose Juan Diaz Fernandez",
        "Jose Juan Diaz Ruiz2026",
        "JV6E HKKS AQK6",
        "Ada Lovelace",
        "Ana 2026",
        "JV6E HK KS AQK6 QR9H",
        "JV6EHKKSAQK6QR9H",
        "Jose\u{a0}Juan\u{a0}Diaz\u{a0}Ruiz",
    ] {
        let chosen = ContactName::chosen(name.to_owned());
        assert_eq!(signed_name(name, theirs), Some(chosen), "{name:?}");
    }
    assert_eq!(signed_name("\u{200b}", theirs), None);
}

/// The blanks of the names below that may part two groups.
const MAY_PART: [char; 4] = ['\u{3164}', '\u{2800}', '\u{200a}', '\u{a0}'];

/// Whether `name`, in which only an ordinary space parts two groups, has the
/// form of an account number.
fn has_the_form(name: &str) -> bool {
    let groups: Vec<&str> = name.split(' ').filter(|group| !group.is_empty()).collect();
    groups.windows(4).any(|row| {
        row[..3].iter().all(|group| group.len() == 4)
            && row[3].len() >= 4
            && row
                .iter()
                .any(|group| group[..4].contains(char::is_numeric))
    })
}

/// [`has_the_form`] for some reading of `name`: every blank of [`MAY_PART`] is
/// tried as a space and as nothing, by itself.
fn some_reading_has_the_form(name: &str) -> bool {
    match name.find(MAY_PART) {
        None => has_the_form(name),
        Some(_) => [" ", ""]
            .into_iter()
            .any(|read| some_reading_has_the_form(&name.replacen(MAY_PART, read, 1))),
    }
}

#[test]
fn a_name_is_judged_as_if_every_reading_of_its_blanks_was_tried() {
    // A fixed row of numbers that look random: the test is the same each time.
    let mut state: u32 = 1;
    let mut below = |bound: u32| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) % bound
    };
    let mut found = [0_u32; 2];
    for _ in 0..4000 {
        let mut name = String::new();
        for place in 0..16 + below(4) {
            let blank = MAY_PART[below(4) as usize];
            let mut rarely = below(12) == 0;
            // A place where a group may end is parted more often than another.
            if place % 4 == 0 {
                rarely = below(12) != 0;
            }
            match (rarely, below(3)) {
                (false, _) => {}
                (true, 0) => name.push(' '),
                (true, _) => name.push(blank),
            }
            name.push(if below(8) == 0 { '7' } else { 'K' });
        }
        let form = some_reading_has_the_form(&name);
        assert_eq!(reads_as_account_number(&name), form, "{name:?}");
        found[usize::from(form)] += 1;
    }
    assert!(found.iter().all(|times| *times > 200), "{found:?}");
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
fn an_unnamed_contact_is_shown_by_the_whole_account_number() {
    let number = crate::port::doubles::chat::account_number(0x5A);
    let name = ContactName::unnamed(&number);
    assert_eq!(name.text(), "5A5A 5A5A 5A5A 5A5A");
}
