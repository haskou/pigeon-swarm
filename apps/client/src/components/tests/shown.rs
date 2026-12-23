// SPDX-License-Identifier: AGPL-3.0-only
//! The type of every text a component draws: a translated message or text a
//! person wrote, and nothing else.
//!
//! The first group of tests decides at compile time that no text type of the
//! layer turns a `String` or a `&str` into itself without an explicit act. The
//! second states the type of each text prop: a prop typed as a `String` would
//! make the closure below fail to compile, so a component that takes plain text
//! does not build.

use crate::components::action::ActionButtonProps;
use crate::components::avatar::AvatarProps;
use crate::components::banner::TierBannerProps;
use crate::components::bullets::BulletsProps;
use crate::components::button::ButtonProps;
use crate::components::chat_row::ChatRowProps;
use crate::components::checkbox::CheckboxProps;
use crate::components::chip::ChipProps;
use crate::components::code_box::{CodeBoxProps, Help};
use crate::components::dialog::DialogProps;
use crate::components::facts::Fact;
use crate::components::field::FieldProps;
use crate::components::gate::{GateTextProps, GateTitleProps, StepLineProps};
use crate::components::marker::TodoMarkerProps;
use crate::components::note::NoteProps;
use crate::components::radio::RadioCardProps;
use crate::components::rail::RailProps;
use crate::components::secret_field::SecretFieldProps;
use crate::components::untrusted::{MessageBodyProps, UntrustedProps, WrittenProps};
use crate::components::user_bar::{MenuRow, UserBarProps};
use crate::screens::first_run::existing::ChoiceRowProps;
use crate::test_probes::implements;
use crate::text::copied::CopyAnswer;
use crate::text::{Key, Message, NoArgs, UserText};

#[test]
fn a_message_cannot_be_made_from_a_string_or_a_literal() {
    // The control case: the probe sees an implementation that exists.
    assert!(implements!(String: From<&'static str>));
    assert!(implements!(UserText: From<Message>));
    assert!(!implements!(Message: From<String>));
    assert!(!implements!(Message: From<&'static str>));
    assert!(!implements!(Message: From<UserText>));
    assert!(!implements!(Message: Default));
    assert!(!implements!(Message: std::str::FromStr));
}

#[test]
fn a_text_of_a_person_is_made_only_by_marking_it() {
    assert!(!implements!(UserText: From<String>));
    assert!(!implements!(UserText: From<&'static str>));
    assert!(!implements!(UserText: std::str::FromStr));
    // The marking is a call of its own.
    assert_eq!(UserText::new("Ada".to_owned()).as_str(), "Ada");
}

fn message<P>(_: fn(&P) -> &Message) {}
fn maybe_message<P>(_: fn(&P) -> &Option<Message>) {}
fn user<P>(_: fn(&P) -> &UserText) {}
fn maybe_user<P>(_: fn(&P) -> &Option<UserText>) {}
fn key<P>(_: fn(&P) -> &Key<NoArgs>) {}

#[test]
fn every_text_a_component_draws_is_a_message_or_a_text_of_a_person() {
    message(|props: &ButtonProps| &props.label);
    message(|props: &ActionButtonProps| &props.label);
    maybe_message(|props: &ButtonProps| &props.spoken);
    maybe_message(|props: &ActionButtonProps| &props.spoken);
    message(|props: &FieldProps| &props.label);
    maybe_message(|props: &FieldProps| &props.placeholder);
    maybe_message(|props: &FieldProps| &props.help);
    maybe_user(|props: &FieldProps| &props.value);
    message(|props: &SecretFieldProps| &props.label);
    message(|props: &SecretFieldProps| &props.reveal_name);
    maybe_message(|props: &SecretFieldProps| &props.placeholder);
    maybe_message(|props: &SecretFieldProps| &props.help);
    maybe_message(|props: &NoteProps| &props.title);
    message(|props: &NoteProps| &props.text);
    message(|props: &TierBannerProps| &props.title);
    message(|props: &TierBannerProps| &props.text);
    message(|props: &ChipProps| &props.label);
    message(|props: &CheckboxProps| &props.label);
    message(|props: &RadioCardProps| &props.title);
    message(|props: &RadioCardProps| &props.text);
    message(|props: &DialogProps| &props.title);
    message(|props: &RailProps| &props.label);
    message(|props: &GateTitleProps| &props.text);
    message(|props: &GateTextProps| &props.text);
    message(|props: &StepLineProps| &props.text);
    message(|props: &CodeBoxProps| &props.label);
    // The line under a code: a message, or an answer that takes no text.
    let _: fn(&CodeBoxProps) -> &Help = |props| &props.help;
    let _: fn(Message) -> Help = Help::Words;
    let _: fn(CopyAnswer) -> Help = Help::Answer;
    user(|props: &CodeBoxProps| &props.value);
    user(|props: &CodeBoxProps| &props.spoken);
    user(|props: &UntrustedProps| &props.text);
    user(|props: &MessageBodyProps| &props.text);
    user(|props: &WrittenProps| &props.text);
    user(|props: &ChatRowProps| &props.name);
    user(|props: &AvatarProps| &props.initial);
    user(|props: &UserBarProps| &props.name);
    message(|props: &UserBarProps| &props.status);
    message(|props: &UserBarProps| &props.label);
    message(|props: &MenuRow| &props.label);
    key(|props: &TodoMarkerProps| &props.what);
    let _: fn(&BulletsProps) -> &Vec<Message> = |props| &props.items;
    let _: fn(&Fact) -> &Message = |fact| &fact.key;
    let _: fn(&Fact) -> &UserText = |fact| &fact.value;
}

#[test]
fn every_text_a_screen_draws_in_a_row_of_choice_is_a_message() {
    // The row sits in a screen, not in `components/`, and draws the same way.
    message(|props: &ChoiceRowProps| &props.title);
    message(|props: &ChoiceRowProps| &props.text);
}

#[test]
fn the_part_a_marker_names_is_a_key_so_no_text_can_be_planted_there() {
    // `what` is a key of a message that takes no value: neither a name nor any
    // text a person wrote can reach the marker.
    assert!(!implements!(Key<NoArgs>: From<String>));
    assert!(!implements!(Key<NoArgs>: From<&'static str>));
}
