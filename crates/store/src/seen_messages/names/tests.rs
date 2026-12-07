// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::hex;

use super::*;

const ACCOUNT: AccountBytes = [0xAB; ACCOUNT_ID_LEN];

fn id() -> MessageId {
    MessageId::from_bytes([0x1D; MESSAGE_ID_LEN])
}

#[test]
fn a_counter_name_is_the_prefix_and_the_account_hex() {
    assert_eq!(
        counter_name(&ACCOUNT),
        format!("seen-message.v1.n.{}", "ab".repeat(32))
    );
    assert_eq!(TOTAL_NAME, "seen-message.v1.total");
}

#[test]
fn every_name_of_the_set_starts_with_the_reserved_prefix() {
    for name in [
        entry_name(Form::Shown, &ACCOUNT, &id()),
        entry_name(Form::Owed, &ACCOUNT, &id()),
        counter_name(&ACCOUNT),
        TOTAL_NAME.to_owned(),
    ] {
        assert!(name.starts_with("seen-message.v1."), "{name}");
        assert!(name.starts_with(super::super::RESERVED_PREFIX), "{name}");
    }
}

#[test]
fn the_names_of_an_account_start_with_its_prefix_and_no_other_does() {
    let other: AccountBytes = [0xAC; ACCOUNT_ID_LEN];
    let prefix = account_prefix(Form::Shown, &ACCOUNT);
    assert!(entry_name(Form::Shown, &ACCOUNT, &id()).starts_with(&prefix));
    assert!(!entry_name(Form::Shown, &other, &id()).starts_with(&prefix));
    assert!(!entry_name(Form::Owed, &ACCOUNT, &id()).starts_with(&prefix));
}

#[test]
fn a_computed_name_is_read_back_to_its_account_and_id() {
    for form in [Form::Shown, Form::Owed] {
        let name = entry_name(form, &ACCOUNT, &id());
        assert_eq!(parse_entry(form, &name), Some((ACCOUNT, id())));
    }
    assert_eq!(parse_counter(&counter_name(&ACCOUNT)), Some(ACCOUNT));
}

#[test]
fn a_name_of_the_other_form_is_not_read_as_this_one() {
    let shown = entry_name(Form::Shown, &ACCOUNT, &id());
    let owed = entry_name(Form::Owed, &ACCOUNT, &id());
    assert_eq!(parse_entry(Form::Owed, &shown), None);
    assert_eq!(parse_entry(Form::Shown, &owed), None);
}

#[test]
fn a_name_in_another_spelling_is_not_an_entry() {
    let name = entry_name(Form::Shown, &ACCOUNT, &id());
    let upper = name.replace("ab", "AB");
    let short = &name[..name.len() - 2];
    let long = format!("{name}00");
    let no_dot = name.replacen('.', "-", 3);
    let extra = format!("{name}.00");
    for spelled in [upper, short.to_owned(), long, no_dot, extra] {
        assert_eq!(parse_entry(Form::Shown, &spelled), None, "{spelled}");
    }
    assert_eq!(parse_entry(Form::Shown, "seen-message.v1.s."), None);
    assert_eq!(parse_entry(Form::Shown, ""), None);
}

#[test]
fn a_counter_name_in_another_spelling_is_not_an_account() {
    let name = counter_name(&ACCOUNT);
    assert_eq!(parse_counter(&name.replace("ab", "AB")), None);
    assert_eq!(parse_counter(&name[..name.len() - 2]), None);
    assert_eq!(parse_counter(&format!("{name}00")), None);
    assert_eq!(parse_counter(TOTAL_NAME), None);
    assert_eq!(
        parse_counter(&format!("{COUNTER_PREFIX}{}", hex::encode(&[1; 3]))),
        None
    );
}
