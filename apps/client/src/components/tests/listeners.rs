// SPDX-License-Identifier: AGPL-3.0-only
//! The kinds of event the components listen for, all of them on one page.
//!
//! The page script sends the values of a form with every click, input, change
//! and key event once any element listens for that kind, for the life of the
//! page. So the whole set of components may ask for six kinds only. One of
//! them, `keydown`, is the Escape key of a dialog or of the Escape scope of a
//! screen, and the page script lets no other key through. Another, `visible`,
//! is of the end mark, and carries no field and no text.

use dioxus::prelude::*;

use crate::components::action::{ActionButton, ActionForm};
use crate::components::avatar::{Avatar, AvatarSize};
use crate::components::banner::TierBanner;
use crate::components::bullets::Bullets;
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::checkbox::Checkbox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::{CodeBox, Help};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::end_mark::{EmptyMark, EndMark};
use crate::components::facts::{Fact, Facts};
use crate::components::field::Field;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::logo::Logo;
use crate::components::marker::{DevBuildNotice, MarkerKind, TodoMarker};
use crate::components::note::{Note, NoteKind};
use crate::components::radio::RadioCard;
use crate::components::rail::Rail;
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::untrusted::{MessageBody, Untrusted};
use crate::components::user_bar::{LinkTone, UserBar};
use crate::components::user_colour::UserColour;
use crate::test_probes::{Page, assert_only_user_colours, msg, user};

/// Every component of the client, once.
fn everything() -> Element {
    rsx! {
        TierBanner { title: msg("Banner"), text: msg("Text") }
        GateCard { width: GateWidth::Regular,
            Logo {}
            StepLine { text: msg("Step 1 of 5") }
            GateTitle { text: msg("Title") }
            GateText { text: msg("Text") }
            Chip { kind: ChipKind::Ok, label: msg("Chip"), icon: IconName::Shield }
            Note { kind: NoteKind::Info, title: msg("Note"), text: msg("Text") }
            Bullets { items: vec![msg("One")] }
            Facts { rows: vec![Fact::new(msg("Key"), user("Value"))] }
            CodeBox { label: msg("Code"), value: user("AB12"), spoken: user("A, B, one, two"), spoken_lang: "en", help: Help::Words(msg("Help")) }
            Icon { name: IconName::Key, size: IconSize::Px22 }
            form {
                Field { name: "plain", label: msg("Plain") }
                SecretField {
                    name: "secret",
                    label: msg("Secret"),
                    shape: SecretShape::Password,
                    revealed: false,
                    reveal_name: msg("Show secret"),
                    ontoggle: |()| {},
                }
                RadioCard { name: "choice", value: "one", title: msg("One"), text: msg("Text"), chosen: true }
                Checkbox { name: "tick", label: msg("Tick"), required: true }
                Button { kind: ButtonKind::Primary, label: msg("Go") }
            }
            ActionForm { id: "back", onsubmit: |_| {} }
            Footer {
                start: rsx! { ActionButton { form: "back", kind: ButtonKind::Ghost, label: msg("Back") } },
                end: rsx! { TodoMarker { what: crate::text::first_run::not_built::LINK_DEVICE } },
            }
            TodoMarker { what: crate::text::first_run::not_built::LINK_DEVICE, kind: MarkerKind::Panel }
        }
        Dialog {
            title: msg("Dialog"),
            backdrop: Backdrop::Opaque,
            dismiss: "back",
            on_escape: |()| {},
            actions: rsx! { ActionButton { form: "back", kind: ButtonKind::Primary, label: msg("Stay") } },
            p { "Body" }
        }
        DevBuildNotice {}
        Rail { form: "home", label: msg("Home"), selected: true }
        ChatRow { form: "chat-row-0", name: user("Ada"), open: false, onsubmit: |()| {} }
        UserBar {
            name: user("Sam"),
            status: msg("Connected"),
            tone: LinkTone::Up,
            label: msg("User menu"),
            settings: super::user_bar::rows().0,
            lock: super::user_bar::rows().1,
        }
        Avatar { initial: user("A"), size: AvatarSize::Px32 }
        Avatar { initial: user("B"), size: AvatarSize::Px40, colour: UserColour::of(&[1; 32]) }
        Untrusted { text: user("Ada") }
        MessageBody { text: user("Hello"), form: "more", onmore: |()| {} }
        EndMark { onseen: |_| {} }
        EmptyMark { id: "field-empty", onempty: |_| {} }
    }
}

#[test]
fn all_components_together_listen_for_six_kinds_of_event_only() {
    let page = Page::open(everything);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["copy", "cut", "keydown", "submit", "toggle", "visible"]
    );
}

#[test]
fn no_component_writes_a_text_style_attribute() {
    let html = Page::open(everything).html();
    assert_only_user_colours(&html);
}

#[test]
fn no_component_draws_what_takes_something_from_outside_the_app() {
    let html = Page::open(everything).html();
    crate::test_probes::assert_takes_nothing_from_outside(&html);
    assert!(!html.contains("<iframe"), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("<link"), "{html}");
}

#[test]
fn the_only_form_a_component_makes_has_no_target() {
    let html = Page::open(everything).html();
    assert!(!html.contains("action=\""), "{html}");
    assert!(!html.contains("method=\""), "{html}");
    assert!(!html.contains("formaction"), "{html}");
}
