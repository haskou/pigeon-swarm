// SPDX-License-Identifier: AGPL-3.0-only
//! The canaries of [`super`]: each printed form of a value is found, and only
//! through its own form (holder SL-HOLD-1421-1426, properties P1 to P6 and P9).
//! The expected texts are spelled here by plain `format!`, never by the code
//! under test.

use std::fmt::{Debug, Display, Formatter, Write as _};

use super::{Form, Leak, MATCH_PREFIX, Watched, assert_no_leaks, every_print_of, leaks};

/// 32 distinct bytes from `first` up in steps of three, none below 0x80 (so no
/// printable ASCII in any slice) and none wrapped (`first` is 0x80 to 0xA2); no
/// slice of them is UTF-8 (a slice starts on a continuation byte, or a lead byte
/// is followed by another lead byte), so none has a text form.
fn value(first: u8) -> Vec<u8> {
    assert!((0x80..=0xA2).contains(&first), "the value would wrap");
    (0..32).map(|at| first + at * 3).collect()
}

fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn escaped(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "\\x{byte:02x}").unwrap();
        text
    })
}

fn decimal_list(bytes: &[u8]) -> String {
    let numbers: Vec<String> = bytes.iter().map(u8::to_string).collect();
    format!("[{}]", numbers.join(", "))
}

/// The leaks that exactly `forms` of the value labelled `label` make.
fn only(log: &str, watched: &[Watched], label: &str, forms: &[Form]) {
    let expected: Vec<Leak> = forms
        .iter()
        .map(|form| Leak {
            label: label.to_owned(),
            form: *form,
        })
        .collect();
    assert_eq!(leaks(log, watched), expected, "log: {log}");
}

/// What `derive(Debug)` prints for an `AccountId`, a `RemoteDevice` and a
/// `MailboxId`: a decimal byte list inside a newtype and inside a struct.
#[derive(Debug)]
#[expect(
    dead_code,
    reason = "read only through the derived Debug the tests print"
)]
struct AccountLike([u8; 32]);

#[derive(Debug)]
#[expect(
    dead_code,
    reason = "read only through the derived Debug the tests print"
)]
struct DeviceLike {
    account_id: AccountLike,
    number: u32,
}

fn account_bytes() -> [u8; 32] {
    value(0x80).try_into().unwrap()
}

#[test]
fn a_value_printed_as_lowercase_hex_is_found_through_that_form_only() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let log = format!("INFO x: account={}", lowercase_hex(&value(0x80)));
    only(&log, &watched, "account", &[Form::LowerHex]);
}

#[test]
fn a_value_printed_as_uppercase_hex_is_found_through_that_form_only() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let log = format!(
        "INFO x: account={}",
        lowercase_hex(&value(0x80)).to_uppercase()
    );
    only(&log, &watched, "account", &[Form::UpperHex]);
}

#[test]
fn a_debug_decimal_list_is_found_through_that_form_only() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let log = format!("WARN x: account={}", decimal_list(&value(0x80)));
    only(&log, &watched, "account", &[Form::DecimalList]);
}

#[test]
fn the_derived_debug_of_a_newtype_and_of_a_struct_holding_it_is_found() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let account = AccountLike(account_bytes());
    only(
        &format!("account={account:?}"),
        &watched,
        "account",
        &[Form::DecimalList],
    );
    let device = DeviceLike {
        account_id: AccountLike(account_bytes()),
        number: 2,
    };
    only(
        &format!("device={device:?}"),
        &watched,
        "account",
        &[Form::DecimalList],
    );
}

#[test]
fn the_debug_text_of_the_value_is_found_through_the_debug_form_too_when_asked() {
    let account = AccountLike(account_bytes());
    let watched = [Watched::bytes("account", &value(0x80)).debug(&account)];
    only(
        &format!("account={account:?}"),
        &watched,
        "account",
        &[Form::DecimalList, Form::DebugText],
    );
}

#[test]
fn the_pretty_debug_of_a_value_one_byte_per_line_is_found() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let account = AccountLike(account_bytes());
    let log = format!("INFO x: account={account:#?}");
    assert!(
        log.lines().count() > 32,
        "the pretty form has one line a byte"
    );
    only(&log, &watched, "account", &[Form::DecimalList]);
}

#[test]
fn a_pretty_debug_formatted_into_a_string_field_reaches_the_log_escaped_and_is_found() {
    let watched = [Watched::bytes("account", &value(0x80))];
    let pretty = format!("{:#?}", AccountLike(account_bytes()));
    // A `tracing` string field prints as the `Debug` of the string: each line
    // break is the two characters backslash and `n`.
    let log = format!("INFO x: account={pretty:?}");
    assert!(log.contains("\\n"), "the line breaks are escaped");
    only(&log, &watched, "account", &[Form::DecimalList]);
}

#[test]
fn the_hex_debug_list_of_a_value_is_found_through_that_form_only() {
    let watched = [Watched::bytes("key", &value(0x80))];
    let bytes = value(0x80);
    for log in [
        format!("k={bytes:02x?}"),
        format!("k={bytes:x?}"),
        format!("k={bytes:#x?}"),
        format!("k={bytes:#04x?}"),
    ] {
        only(&log, &watched, "key", &[Form::HexList]);
    }
}

#[test]
fn a_small_byte_in_a_hex_debug_list_prints_with_and_without_its_leading_zero() {
    // Bytes 0x01.. print as `1` in `{:x?}` and as `01` in `{:02x?}`.
    let small: Vec<u8> = (1..=12).collect();
    let watched = [Watched::bytes("small", &small)];
    only(&format!("{small:x?}"), &watched, "small", &[Form::HexList]);
    only(
        &format!("{small:02x?}"),
        &watched,
        "small",
        &[Form::HexList],
    );
}

#[test]
fn the_escape_ascii_print_of_bytes_that_mix_printable_and_high_ones_is_found() {
    // Printable bytes stay as they are in `escape_ascii` and in the `Debug` of
    // `bytes::Bytes`, so the print is not the all-`\\xNN` form.
    let mixed: Vec<u8> = (0..32)
        .map(|at: u8| {
            if at.is_multiple_of(2) {
                0xC0 + at
            } else {
                b'A' + at
            }
        })
        .collect();
    let watched = [Watched::bytes("key", &mixed)];
    let log = format!("k=b\"{}\"", mixed.escape_ascii());
    assert!(log.contains('B'), "{log}");
    only(&log, &watched, "key", &[Form::EscapedBytes]);
}

#[test]
fn the_escaped_bytes_of_a_value_are_found_through_that_form_only() {
    let watched = [Watched::bytes("blob", &value(0x80))];
    only(
        &format!("blob={}", escaped(&value(0x80))),
        &watched,
        "blob",
        &[Form::EscapedBytes],
    );
}

#[test]
fn a_text_secret_with_spaces_is_found_as_it_is() {
    let watched = [Watched::text("password", "correct horse battery staple")];
    only(
        "INFO x: typed correct horse battery staple here",
        &watched,
        "password",
        &[Form::RawText],
    );
}

#[test]
fn a_text_secret_a_log_wraps_across_lines_is_found() {
    let watched = [Watched::text("password", "correct horse battery staple")];
    only(
        "INFO x: typed correct horse\n    battery staple here",
        &watched,
        "password",
        &[Form::RawText],
    );
}

#[test]
fn a_text_secret_printed_as_a_debug_str_is_found_through_its_escaped_form_only() {
    // The first and the last twelve bytes hold a quote or a backslash, so no
    // plain slice of the text is in the escaped print.
    let text = "\"a\\b\"\nmiddle plain words in the middle\n\"c\\d\"";
    let watched = [Watched::text("password", text)];
    let log = format!("INFO x: password={text:?}");
    only(&log, &watched, "password", &[Form::EscapedText]);
}

#[test]
fn a_text_secret_is_also_found_in_the_forms_of_its_bytes() {
    let text = "correct horse battery staple";
    let watched = [Watched::text("password", text)];
    only(
        &format!("bytes={}", decimal_list(text.as_bytes())),
        &watched,
        "password",
        &[Form::DecimalList],
    );
    only(
        &format!("hex={}", lowercase_hex(text.as_bytes())),
        &watched,
        "password",
        &[Form::LowerHex],
    );
}

#[test]
fn a_value_printed_from_its_head_only_or_its_tail_only_is_found_in_every_form() {
    let bytes = value(0x80);
    let watched = [Watched::bytes("account", &bytes)];
    let head = &bytes[..MATCH_PREFIX];
    let tail = &bytes[bytes.len() - MATCH_PREFIX..];
    for part in [head, tail] {
        only(
            &format!("x={}", lowercase_hex(part)),
            &watched,
            "account",
            &[Form::LowerHex],
        );
        only(
            &format!("x={}", lowercase_hex(part).to_uppercase()),
            &watched,
            "account",
            &[Form::UpperHex],
        );
        let numbers: Vec<String> = part.iter().map(u8::to_string).collect();
        only(
            &format!("x=[{}", numbers.join(", ")),
            &watched,
            "account",
            &[Form::DecimalList],
        );
        only(
            &format!("x={}", escaped(part)),
            &watched,
            "account",
            &[Form::EscapedBytes],
        );
    }
    // Twelve bytes from the middle are neither the head nor the tail.
    let middle = &bytes[10..10 + MATCH_PREFIX];
    assert_no_leaks(&format!("x={}", lowercase_hex(middle)), &watched);
    assert_no_leaks(&format!("x=[{}", decimal_list(middle)), &watched);
}

#[test]
fn a_value_that_has_a_display_is_found_through_the_display_form() {
    struct Shown;
    impl Display for Shown {
        fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("pigeon:7Qk-93x-Lm2")
        }
    }
    let watched = [Watched::bytes("account", &value(0x80)).display(&Shown)];
    only(
        "INFO x: account=pigeon:7Qk-93x-Lm2",
        &watched,
        "account",
        &[Form::DisplayText],
    );
}

#[test]
fn a_text_the_test_names_is_found_through_the_given_form() {
    let watched = [Watched::given(
        "source prefix",
        &["10.20.30.40", "V4(169090600)"],
    )];
    only(
        "WARN x: from 10.20.30.40",
        &watched,
        "source prefix",
        &[Form::Given],
    );
}

#[test]
fn a_log_of_other_values_reports_nothing_and_each_value_is_told_apart() {
    let watched = [
        Watched::bytes("alice", &value(0x80)),
        Watched::bytes("bob", &value(0x90)),
    ];
    assert_no_leaks("INFO x: nothing to see", &watched);
    assert_no_leaks(
        "INFO x: id=[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]",
        &watched,
    );
    only(
        &format!("bob={}", decimal_list(&value(0x90))),
        &watched,
        "bob",
        &[Form::DecimalList],
    );
}

#[test]
#[should_panic(expected = "the log prints what must never be logged")]
fn assert_no_leaks_fails_on_a_leak_and_names_the_form_not_the_log() {
    let watched = [Watched::bytes("account", &value(0x80))];
    assert_no_leaks(&decimal_list(&value(0x80)), &watched);
}

#[test]
#[should_panic(expected = "an empty value is in every log")]
fn an_empty_value_cannot_be_watched() {
    let _ = Watched::bytes("nothing", &[]);
}

#[test]
fn a_debug_that_prints_nothing_of_the_bytes_leaves_the_value_unfound() {
    #[derive(Debug)]
    struct Redacted;
    let watched = [Watched::bytes("account", &value(0x80)).debug(&Redacted)];
    assert_no_leaks("INFO x: account=<hidden>", &watched);
    only(
        "INFO x: account=Redacted",
        &watched,
        "account",
        &[Form::DebugText],
    );
}

/// An error whose three prints differ, as a derived `Debug` of a struct does.
struct Refused(Vec<u8>);

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused")
    }
}

impl Debug for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Refused").field(&self.0).finish()
    }
}

#[test]
fn every_print_of_holds_the_display_the_debug_and_the_pretty_debug() {
    let printed = every_print_of(&Refused(vec![1, 2]));

    assert_eq!(
        printed,
        "refused\nRefused([1, 2])\nRefused(\n    [\n        1,\n        2,\n    ],\n)"
    );
}

#[test]
fn a_debug_that_prints_the_input_as_a_list_is_found_through_every_print_of() {
    let secret = value(0x80);
    let printed = every_print_of(&Refused(secret.clone()));

    let found = leaks(&printed, &[Watched::bytes("the input", &secret)]);

    assert!(
        found.iter().any(|leak| leak.form == Form::DecimalList),
        "{found:?}"
    );
}
