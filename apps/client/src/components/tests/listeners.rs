// SPDX-License-Identifier: AGPL-3.0-only
//! The kinds of event the components listen for, all of them on one page.
//!
//! The page script sends the values of a form with every click, input, change
//! and key event once any element listens for that kind, for the life of the
//! page. So the whole set of components may ask for four kinds only.

use dioxus::prelude::*;

use crate::components::action::{ActionButton, ActionForm};
use crate::components::avatar::{Avatar, AvatarSize};
use crate::components::banner::TierBanner;
use crate::components::bullets::Bullets;
use crate::components::button::{Button, ButtonKind};
use crate::components::chat_row::ChatRow;
use crate::components::checkbox::Checkbox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::CodeBox;
use crate::components::dialog::{Backdrop, Dialog};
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
use crate::test_probes::{Page, assert_only_user_colours};
use crate::todo_card;

/// Every component of the client, once.
fn everything() -> Element {
    rsx! {
        TierBanner { title: "Banner", text: "Text" }
        GateCard { width: GateWidth::Regular,
            Logo {}
            StepLine { text: "Step 1 of 5" }
            GateTitle { text: "Title" }
            GateText { text: "Text" }
            Chip { kind: ChipKind::Ok, label: "Chip", icon: IconName::Shield }
            Note { kind: NoteKind::Info, title: "Note", text: "Text" }
            Bullets { items: vec!["One".to_owned()] }
            Facts { rows: vec![Fact::new("Key", "Value")] }
            CodeBox { label: "Code", value: "AB12", spoken: "A, B, one, two", help: "Help" }
            Icon { name: IconName::Key, size: IconSize::Px22 }
            form {
                Field { name: "plain", label: "Plain" }
                SecretField {
                    name: "secret",
                    label: "Secret",
                    shape: SecretShape::Password,
                    revealed: false,
                    reveal_name: "Show secret",
                    ontoggle: |()| {},
                }
                RadioCard { name: "choice", value: "one", title: "One", text: "Text", chosen: true }
                Checkbox { name: "tick", label: "Tick", required: true }
                Button { kind: ButtonKind::Primary, label: "Go" }
            }
            ActionForm { id: "back", onsubmit: |_| {} }
            Footer {
                start: rsx! { ActionButton { form: "back", kind: ButtonKind::Ghost, label: "Back" } },
                end: rsx! { TodoMarker { card: todo_card!("PS-051"), what: "A part" } },
            }
            TodoMarker { card: todo_card!("PS-051"), what: "A part", kind: MarkerKind::Panel }
        }
        Dialog {
            title: "Dialog",
            backdrop: Backdrop::Opaque,
            dismiss: "back",
            actions: rsx! { ActionButton { form: "back", kind: ButtonKind::Primary, label: "Stay" } },
            p { "Body" }
        }
        DevBuildNotice {}
        Rail { form: "home", label: "Home", selected: true }
        ChatRow { form: "chat-row-0", name: "Ada", open: false, onsubmit: |()| {} }
        UserBar {
            name: "Sam",
            status: "Connected",
            tone: LinkTone::Up,
            settings_form: "settings",
            settings_label: "User settings",
            settings_marker: "settings-marker",
        }
        Avatar { initial: "A", size: AvatarSize::Px32 }
        Avatar { initial: "B", size: AvatarSize::Px40, colour: UserColour::of(&[1; 32]) }
        Untrusted { text: "Ada" }
        MessageBody { text: "Hello" }
    }
}

#[test]
fn all_components_together_listen_for_four_kinds_of_event_only() {
    let page = Page::open(everything);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["copy", "cut", "submit", "toggle"]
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
