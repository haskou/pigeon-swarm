// SPDX-License-Identifier: AGPL-3.0-only
//! Planted payloads in every text slot of every component: each one comes out
//! as text. A slot is a prop that takes text which is not a constant of the
//! program at every call site.

use dioxus::prelude::*;

use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize};
use crate::components::banner::TierBanner;
use crate::components::bullets::Bullets;
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::checkbox::Checkbox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::{CodeBox, Help};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::facts::{Fact, Facts};
use crate::components::field::Field;
use crate::components::gate::{GateText, GateTitle, StepLine};
use crate::components::note::{Note, NoteKind};
use crate::components::radio::RadioCard;
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::untrusted::{
    MessageBody, Sentence, Untrusted, Written, attr_sentence, attr_text,
};
use crate::components::user_bar::{LinkTone, UserBar};
use crate::components::user_colour::UserColour;
use crate::test_probes::{
    assert_name_shows_text, assert_slot_shows_text, english, msg, render, user,
};
use crate::text::arguments::Named;
use crate::text::common::marker;
use crate::text::{Message, UserText};

/// Draws with an owned copy of the planted text, as a prop that takes a
/// translated message takes it.
fn slot(draw: impl Fn(Message) -> Element + Clone + 'static) {
    assert_slot_shows_text(move |text| {
        let text = msg(text);
        let draw = draw.clone();
        render(move || draw(text.clone()))
    });
}

/// Like `slot`, for a prop that takes the text of a person.
fn user_slot(draw: impl Fn(UserText) -> Element + Clone + 'static) {
    assert_slot_shows_text(move |text| {
        let text = user(text);
        let draw = draw.clone();
        render(move || draw(text.clone()))
    });
}

/// Like `user_slot`, for a slot that holds a name.
fn name_slot(draw: impl Fn(UserText) -> Element + Clone + 'static) {
    assert_name_shows_text(move |text| {
        let text = user(text);
        let draw = draw.clone();
        render(move || draw(text.clone()))
    });
}

#[test]
fn the_title_of_a_card_shows_a_payload_as_text() {
    slot(|text| rsx! { GateTitle { text } });
}

#[test]
fn the_text_of_a_card_shows_a_payload_as_text() {
    slot(|text| rsx! { GateText { text } });
}

#[test]
fn the_step_line_shows_a_payload_as_text() {
    slot(|text| rsx! { StepLine { text } });
}

#[test]
fn the_label_of_a_button_shows_a_payload_as_text() {
    slot(|label| rsx! { Button { kind: ButtonKind::Primary, label } });
}

#[test]
fn the_label_of_an_action_button_shows_a_payload_as_text() {
    slot(|label| rsx! { ActionButton { form: "back", kind: ButtonKind::Ghost, label } });
}

#[test]
fn the_spoken_name_of_a_button_shows_a_payload_as_text() {
    slot(|spoken| rsx! { Button { kind: ButtonKind::Neutral, label: msg("Copy"), spoken } });
}

#[test]
fn the_label_of_a_field_shows_a_payload_as_text() {
    slot(|label| rsx! { Field { name: "node", label } });
}

#[test]
fn the_help_of_a_field_shows_a_payload_as_text() {
    slot(|help| rsx! { Field { name: "node", label: msg("Node address"), help } });
}

#[test]
fn the_starting_text_of_a_field_stays_inside_its_attribute() {
    user_slot(|value| rsx! { Field { name: "node", label: msg("Node address"), value } });
}

#[test]
fn the_label_of_a_secret_field_shows_a_payload_as_text() {
    slot(|label| {
        rsx! {
            SecretField {
                name: "password",
                label,
                shape: SecretShape::Password,
                revealed: false,
                reveal_name: msg("Show password"),
                ontoggle: |()| {},
            }
        }
    });
}

#[test]
fn the_help_of_a_secret_field_shows_a_payload_as_text() {
    slot(|help| {
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed: true,
                reveal_name: msg("Show password"),
                ontoggle: |()| {},
                help,
            }
        }
    });
}

#[test]
fn the_title_of_a_notice_shows_a_payload_as_text() {
    slot(|title| rsx! { Note { kind: NoteKind::Danger, title, text: msg("Text") } });
}

#[test]
fn the_text_of_a_notice_shows_a_payload_as_text() {
    slot(|text| rsx! { Note { kind: NoteKind::Info, title: msg("Title"), text } });
}

#[test]
fn the_label_of_a_chip_shows_a_payload_as_text() {
    slot(|label| rsx! { Chip { kind: ChipKind::Line, label } });
}

#[test]
fn the_title_of_a_radio_card_shows_a_payload_as_text() {
    slot(|title| rsx! { RadioCard { name: "find", value: "one", title, text: msg("Text") } });
}

#[test]
fn the_text_of_a_radio_card_shows_a_payload_as_text() {
    slot(|text| rsx! { RadioCard { name: "find", value: "one", title: msg("Title"), text } });
}

#[test]
fn the_label_of_a_checkbox_shows_a_payload_as_text() {
    slot(|label| rsx! { Checkbox { name: "tick", label } });
}

#[test]
fn the_title_of_a_dialog_shows_a_payload_as_text() {
    slot(|title| {
        rsx! {
            Dialog {
                title,
                backdrop: Backdrop::Opaque,
                dismiss: "stay",
                on_escape: |()| {},
                actions: rsx! { "actions" },
                p { "body" }
            }
        }
    });
}

#[test]
fn the_body_of_a_dialog_shows_a_payload_as_text() {
    slot(|text| {
        rsx! {
            Dialog {
                title: msg("Title"),
                backdrop: Backdrop::SeeThrough,
                dismiss: "stay",
                on_escape: |()| {},
                actions: rsx! { "actions" },
                p { "{text}" }
            }
        }
    });
}

#[test]
fn the_name_of_a_fact_shows_a_payload_as_text() {
    slot(|key| rsx! { Facts { rows: vec![Fact::new(key, user("value"))] } });
}

#[test]
fn the_value_of_a_fact_shows_a_payload_as_text() {
    name_slot(|value| rsx! { Facts { rows: vec![Fact::new(msg("Node"), value)] } });
}

#[test]
fn the_label_of_a_code_box_shows_a_payload_as_text() {
    slot(
        |label| rsx! { CodeBox { label, value: user("AB12"), spoken: user("A, B, one, two"), spoken_lang: "en", help: Help::Words(msg("Help")) } },
    );
}

#[test]
fn the_code_of_a_code_box_shows_a_payload_as_text() {
    user_slot(
        |value| rsx! { CodeBox { label: msg("Code"), value, spoken: user("A, B"), spoken_lang: "en", help: Help::Words(msg("Help")) } },
    );
}

#[test]
fn the_spoken_form_of_a_code_box_stays_inside_its_attribute() {
    user_slot(
        |spoken| rsx! { CodeBox { label: msg("Code"), value: user("AB12"), spoken, spoken_lang: "en", help: Help::Words(msg("Help")) } },
    );
}

#[test]
fn the_help_of_a_code_box_shows_a_payload_as_text() {
    slot(
        |help| rsx! { CodeBox { label: msg("Code"), value: user("AB12"), spoken: user("A, B"), spoken_lang: "en", help: Help::Words(help) } },
    );
}

#[test]
fn an_item_of_a_bullet_list_shows_a_payload_as_text() {
    slot(|item| rsx! { Bullets { items: vec![item] } });
}

#[test]
fn the_title_of_the_banner_shows_a_payload_as_text() {
    slot(|title| rsx! { TierBanner { title, text: msg("Text") } });
}

#[test]
fn the_text_of_the_banner_shows_a_payload_as_text() {
    slot(|text| rsx! { TierBanner { title: msg("Title"), text } });
}

#[test]
fn an_untrusted_name_shows_a_payload_as_text() {
    name_slot(|text| rsx! { Untrusted { text } });
}

#[test]
fn a_message_shows_a_payload_as_text() {
    user_slot(|text| rsx! { MessageBody { text, form: "more", onmore: |()| {} } });
}

#[test]
fn a_short_written_text_shows_a_payload_as_text() {
    user_slot(|text| rsx! { Written { text } });
}

#[test]
fn the_name_of_a_chat_row_shows_a_payload_as_text() {
    name_slot(|name| rsx! { ChatRow { form: "chat-row-0", name, open: false, onsubmit: |()| {} } });
}

#[test]
fn the_initial_of_an_avatar_shows_a_payload_as_text() {
    user_slot(|initial| rsx! { Avatar { initial, size: AvatarSize::Px40 } });
}

#[test]
fn the_initial_of_a_coloured_avatar_shows_a_payload_as_text() {
    let colour = Some(UserColour::of(&[1; 32]));
    user_slot(move |initial| rsx! { Avatar { initial, size: AvatarSize::Px32, colour } });
}

#[test]
fn the_own_name_of_the_user_bar_shows_a_payload_as_text() {
    name_slot(|name| {
        rsx! {
            UserBar {
                name,
                status: msg("Connected"),
                tone: LinkTone::Up,
                label: msg("User menu"),
                settings: super::user_bar::rows().0,
                lock: super::user_bar::rows().1,
            }
        }
    });
}

#[test]
fn a_name_in_a_whole_message_shows_a_payload_as_text() {
    name_slot(|name| {
        let parts = english().sentence(marker::NOT_BUILT_LABEL, &Named, &[name]);
        rsx! { Sentence { parts } }
    });
}

#[test]
fn a_name_in_a_whole_message_in_an_attribute_stays_inside_it() {
    for payload in crate::test_probes::PAYLOADS {
        let value =
            attr_sentence(&english().sentence(marker::NOT_BUILT_LABEL, &Named, &[user(payload)]));
        let html = render(move || rsx! { p { title: value.clone(), "x" } });
        let plain = render(|| rsx! { p { title: msg("Not built yet: plain"), "x" } });
        for mark in ['<', '>'] {
            assert_eq!(
                html.matches(mark).count(),
                plain.matches(mark).count(),
                "{payload:?}: {html}"
            );
        }
        assert_eq!(html.matches("title=").count(), 1, "{payload:?}: {html}");
        assert_eq!(html.matches('\u{2068}').count(), 1, "{payload:?}: {html}");
        assert_eq!(html.matches('\u{2069}').count(), 1, "{payload:?}: {html}");
        // The only quotes are the two around the value.
        assert_eq!(html.matches('"').count(), 2, "{payload:?}: {html}");
    }
}

#[test]
fn a_name_in_an_attribute_shows_a_payload_as_text() {
    assert_name_shows_text(|name| {
        let value = attr_text(&user(name));
        render(move || rsx! { p { title: value.clone(), "x" } })
    });
}
