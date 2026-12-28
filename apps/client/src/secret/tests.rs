// SPDX-License-Identifier: AGPL-3.0-only
//! The checks that read a typed secret, and what the secret types implement.

use std::fmt::{Debug, Display};

use super::{
    AnswerShape, PasswordEntry, PasswordRefusal, PasswordVerdict, SecretText, accept, answer_shape,
    judge,
};
use crate::port::password::{BrokenRule, PasswordRules};
use crate::test_probes::implements;

fn secret(text: &str) -> SecretText {
    SecretText::from_field(text.to_owned())
}

fn entry(password: &str, repeat: &str) -> PasswordEntry {
    PasswordEntry::new(secret(password), secret(repeat))
}

/// Rules that give this answer to every password.
struct Rules(Option<BrokenRule>);

impl PasswordRules for Rules {
    fn broken_rule(&self, _new: &SecretText) -> Option<BrokenRule> {
        self.0
    }
}

/// The verdict on the two fields, for a password that breaks no rule.
fn judged(password: &str, repeat: &str) -> PasswordVerdict {
    judge(&entry(password, repeat), &Rules(None))
}

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    // The control of the tests below: the probe can answer yes.
    assert!(implements!(Vec<u8>: Debug));
    assert!(implements!(String: Display));
    assert!(implements!(String: Clone));
    assert!(implements!(String: PartialEq));
    assert!(implements!(String: Default));
}

#[test]
fn a_secret_text_cannot_be_printed_copied_or_compared() {
    assert!(!implements!(SecretText: Debug));
    assert!(!implements!(SecretText: Display));
    assert!(!implements!(SecretText: Clone));
    assert!(!implements!(SecretText: PartialEq));
    assert!(!implements!(SecretText: Default));
}

#[test]
fn a_password_entry_cannot_be_printed_or_copied() {
    assert!(!implements!(PasswordEntry: Debug));
    assert!(!implements!(PasswordEntry: Display));
    assert!(!implements!(PasswordEntry: Clone));
}

#[test]
fn a_secret_text_gives_the_typed_text_to_the_backend() {
    let typed = secret("correct horse");
    assert_eq!(typed.as_str(), "correct horse");
    assert_eq!(typed.as_bytes(), b"correct horse");
}

#[test]
fn a_secret_text_lends_its_wiping_text_whole_and_uncopied() {
    let pasted = secret("PLANTEDX7Q");
    let lent: &zeroize::Zeroizing<String> = pasted.wiping_text();
    assert_eq!(lent.as_str(), "PLANTEDX7Q");
    assert!(std::ptr::eq(lent.as_ptr(), pasted.as_str().as_ptr()));
}

#[test]
fn two_equal_fields_are_ready() {
    assert_eq!(
        judged("four random words", "four random words"),
        PasswordVerdict::Ready
    );
}

#[test]
fn two_different_fields_are_a_mismatch() {
    assert_eq!(
        judged("four random words", "four random word"),
        PasswordVerdict::Mismatch
    );
}

#[test]
fn a_difference_in_case_is_a_mismatch() {
    assert_eq!(judged("Password", "password"), PasswordVerdict::Mismatch);
}

#[test]
fn a_space_at_the_start_is_flagged() {
    assert_eq!(
        judged(" four words", " four words"),
        PasswordVerdict::EdgeSpace
    );
}

#[test]
fn a_space_at_the_end_is_flagged() {
    assert_eq!(
        judged("four words ", "four words "),
        PasswordVerdict::EdgeSpace
    );
}

#[test]
fn a_tab_or_a_wide_space_at_an_end_is_flagged() {
    assert_eq!(judged("words\t", "words\t"), PasswordVerdict::EdgeSpace);
    assert_eq!(
        judged("\u{3000}words", "\u{3000}words"),
        PasswordVerdict::EdgeSpace
    );
}

#[test]
fn a_space_in_the_middle_is_not_flagged() {
    assert_eq!(judged("a b", "a b"), PasswordVerdict::Ready);
}

#[test]
fn a_mismatch_wins_over_a_space_at_an_end() {
    assert_eq!(judged(" words", "words"), PasswordVerdict::Mismatch);
}

#[test]
fn a_difference_wins_over_a_broken_rule_and_a_broken_rule_over_a_space() {
    let broken = Rules(Some(BrokenRule::TooShort));
    let verdict = |password, repeat| judge(&entry(password, repeat), &broken);
    assert_eq!(verdict("words", "word"), PasswordVerdict::Mismatch);
    for typed in ["words", " words"] {
        let breaks = PasswordVerdict::Breaks(BrokenRule::TooShort);
        assert_eq!(verdict(typed, typed), breaks);
    }
}

#[test]
fn a_refused_password_names_its_field_and_a_space_at_an_end_is_refused_once() {
    let rule = BrokenRule::TooShort;
    let field = |why: PasswordRefusal| (why, why.to_correct("new", "repeat"));
    for space_told in [false, true] {
        let refused = |verdict: PasswordVerdict| verdict.refusal(space_told).map(field);
        let mismatch = Some((PasswordRefusal::Mismatch, "repeat"));
        assert_eq!(refused(PasswordVerdict::Mismatch), mismatch);
        let breaks = Some((PasswordRefusal::Breaks(rule), "new"));
        assert_eq!(refused(PasswordVerdict::Breaks(rule)), breaks);
        let space = (!space_told).then_some((PasswordRefusal::EdgeSpace, "new"));
        assert_eq!(refused(PasswordVerdict::EdgeSpace), space);
        assert_eq!(refused(PasswordVerdict::Ready), None);
    }
}

#[test]
fn two_empty_fields_are_left_to_the_account_library() {
    // The client has no password rule of its own: the library refuses an
    // empty password.
    assert_eq!(judged("", ""), PasswordVerdict::Ready);
}

#[test]
fn accept_gives_the_password_and_not_the_repeat() {
    let password = accept(entry("the password", "the password"));
    assert_eq!(password.as_str(), "the password");
}

#[test]
fn four_letters_or_digits_are_a_whole_group() {
    for typed in ["3my6", "ABCD", "0000"] {
        assert_eq!(answer_shape(&secret(typed)), AnswerShape::WholeGroup);
    }
}

#[test]
fn a_group_with_its_check_letter_is_a_whole_group() {
    // The letter can be a digit, and whether it fits is not looked at.
    for typed in ["3my6k", "ABCDE", "00000", "3my6z"] {
        assert_eq!(answer_shape(&secret(typed)), AnswerShape::WholeGroup);
    }
}

#[test]
fn three_characters_are_malformed() {
    assert_eq!(answer_shape(&secret("3my")), AnswerShape::Malformed);
}

#[test]
fn six_characters_are_malformed() {
    assert_eq!(answer_shape(&secret("3my6kk")), AnswerShape::Malformed);
}

#[test]
fn an_empty_answer_is_malformed() {
    assert_eq!(answer_shape(&secret("")), AnswerShape::Malformed);
}

#[test]
fn a_space_makes_an_answer_malformed() {
    for typed in ["3m 6", " 3my", "3my6 ", "3my k", "3my6 k"] {
        assert_eq!(answer_shape(&secret(typed)), AnswerShape::Malformed);
    }
}

#[test]
fn a_sign_or_a_letter_outside_ascii_makes_an_answer_malformed() {
    for typed in ["3m-6", "3my6-", "3my_k", "3my6-k", "3mé", "äbcd", "äbc"] {
        assert_eq!(answer_shape(&secret(typed)), AnswerShape::Malformed);
    }
}

#[test]
fn a_verdict_holds_no_character_of_the_secret() {
    let verdict = format!("{:?}", judged("zq9-planted", "zq9-planted"));
    assert_eq!(verdict, "Ready");
    // Nor does it say which of the two forms was typed.
    for typed in ["zq9x", "zq9xk"] {
        let shape = format!("{:?}", answer_shape(&secret(typed)));
        assert_eq!(shape, "WholeGroup");
    }
}
