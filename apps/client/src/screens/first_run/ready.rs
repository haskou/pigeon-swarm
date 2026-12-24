// SPDX-License-Identifier: AGPL-3.0-only
//! The account is ready. For a new account: the node, the protection of this
//! device and the account number. For a restored one: that it is on this
//! device, that no old message is, and that the other devices stay in the
//! account.
//!
//! The node address and the account number are shown as text. The account
//! number is the text the backend gave; nothing here formats or shortens it.
//! The card starts at the left edge, mark and title included, as the design
//! draws it: only the welcome is centred.
//!
//! "Open Pigeon Swarm" hands the open account to the app. The button is busy
//! while it goes over; a hand-over that failed shows its note above the facts.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, NoticeBox};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::code_box::{CodeBox, Help};
use crate::components::facts::{Fact, Facts};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, ready as notices};
use crate::model::first_run::{Ready, ReadyFor, ReadyPhase};
use crate::port::first_run::seed::spell_group;
use crate::port::first_run::{AccountNumber, NodeAddress, Tier};
use crate::text::UserText;
use crate::text::first_run::{ready as key, restore};
use crate::text::spoken::SpokenWords;

/// A number or an id of groups apart by a space, for a screen reader: every group spelled one
/// character at a time with the words of `words`, with a pause between groups. Every screen
/// that reads a number or an id aloud uses this one function.
#[must_use]
pub fn spoken(number: &str, words: &SpokenWords) -> String {
    number
        .split_whitespace()
        .map(|group| spell_group(group, words).as_str().to_owned())
        .collect::<Vec<_>>()
        .join("; ")
}

/// What the screen shows of a new account: how to keep it, its node, the
/// protection of this device and its number.
#[component]
fn NewAccount(node: NodeAddress, tier: Tier, number: AccountNumber) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let system_login = match tier {
        Tier::SystemLogin => Some(strings::SYSTEM_LOGIN_NOTICE),
        Tier::Hardware | Tier::PasswordOnly | Tier::Unrecognised => None,
    };
    let rows = vec![
        Fact::new(
            words.plain(key::NODE),
            UserText::new(node.text().to_owned()),
        ),
        Fact::new(
            words.plain(key::PROTECTED_BY),
            UserText::from(words.plain(notices::tier(tier))),
        ),
    ];
    let number = number.text();
    rsx! {
        if let Some(notice) = system_login {
            NoticeBox { notice }
        }
        Facts { rows }
        CodeBox {
            label: words.plain(key::NUMBER_LABEL),
            value: UserText::new(number.to_owned()),
            spoken: UserText::new(spoken(number, &spoken_words)),
            spoken_lang: spoken_words.language().tag(),
            help: Help::Words(words.plain(key::NUMBER_HELP)),
        }
    }
}

/// The screen in the state `state`.
#[component]
pub fn ReadyView(state: Ready) -> Element {
    let words = texts();
    let account = state.account;
    let (title, text) = match account {
        ReadyFor::NewAccount => (key::TITLE, key::BODY),
        ReadyFor::RestoredAccount => (restore::DONE_TITLE, restore::DONE_TEXT),
    };
    let (busy, fault) = match state.phase {
        ReadyPhase::Shown => (false, None),
        ReadyPhase::Opening | ReadyPhase::Opened => (true, None),
        ReadyPhase::Failed(fault) => (false, Some(notices::open_fault(fault, account))),
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            div { class: "done-mark",
                Icon { name: IconName::Check, size: IconSize::Px28 }
            }
            // The end of a restore is a step of its card: its title is read.
            GateTitle { text: words.plain(title), focus: account == ReadyFor::RestoredAccount }
            GateText { text: words.plain(text) }
            if let Some(notice) = fault {
                NoticeBox { notice }
            }
            match account {
                ReadyFor::NewAccount => rsx! {
                    NewAccount { node: state.node, tier: state.tier, number: state.account_number }
                },
                ReadyFor::RestoredAccount => rsx! {
                    GateText { text: words.plain(restore::DONE_HISTORY) }
                    GateText { text: words.plain(restore::DONE_DEVICES) }
                },
            }
            Footer {
                end: rsx! {
                    ActionButton {
                        form: Control::ReadyOpen.form(),
                        kind: ButtonKind::Primary,
                        label: words.plain(key::OPEN),
                        busy,
                    }
                },
            }
        }
        Act { control: Control::ReadyOpen }
    }
}
