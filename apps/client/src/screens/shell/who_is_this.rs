// SPDX-License-Identifier: AGPL-3.0-only
//! "Who is this": the account a result or a card names, before the add; and
//! the contact just added, with the safety number ("Who is this, with the
//! number").
//!
//! Before the add nothing is stored and every account is "Not verified".
//! After it the chip is the trust the account library stores, never a guess. The
//! name, the account number and the chip stand in one box.

use dioxus::prelude::*;

use super::compare::Compare;
use super::parts::{LabelledName, SafetyBlock, TrustChip, Who, beside_number};
use super::requests::BesideLine;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::NAMES_NOTE;
use crate::model::shell::strings::add::{KEYS_COMPARE, add_fault, nodes_line};
use crate::model::shell::strings::requests::counted;
use crate::model::shell::{AddStep, Check};
use crate::port::chat::{Added, Trust};
use crate::port::first_run::AccountNumber;
use crate::screens::first_run::NoticeBox;
use crate::text::UserText;
use crate::text::requests::accept;
use crate::text::shell::{add, alias, trust as key};

/// An account before the add: its username when a search found it, its account
/// `number`, and the refusal of an add that failed. `colour` is the colour of the
/// account, which fills the avatar. `compares` when the add was refused until the
/// number is compared on the message request of the person.
#[component]
pub fn Preview(
    name: Option<UserText>,
    number: AccountNumber,
    colour: UserColour,
    step: AddStep,
    compares: bool,
) -> Element {
    let initial = name
        .as_ref()
        .map_or_else(|| UserText::new("#".to_owned()), initial_of);
    rsx! {
        div { class: "who",
            Who {
                mark: rsx! {
                    Avatar { initial, size: AvatarSize::Px40, colour }
                },
                label: name.is_some().then(|| texts().plain(add::WAY_USERNAME)),
                name: name.clone().map(|name| rsx! {
                    Untrusted { text: name }
                }),
                number,
                whole: true,
                TrustChip { trust: Trust::NotVerified }
            }
            if name.is_some() {
                NoticeBox { notice: NAMES_NOTE }
            }
            if let AddStep::Refused(fault) = step {
                NoticeBox { notice: if compares { KEYS_COMPARE } else { add_fault(fault) } }
            }
        }
    }
}

/// The contact just added, with the safety number and the comparison, how many
/// messages of its request the add deleted, when it deleted any, and that its
/// card changed the way to it, when it did. `own` is the own name as the contact
/// sees it.
#[component]
pub fn AddedView(added: Added, check: Check, own: Option<UserText>) -> Element {
    let name = UserText::new(added.contact.name.text().to_owned());
    let trust = added.contact.trust;
    rsx! {
        div { class: "who",
            Who {
                mark: rsx! {
                    Avatar {
                        initial: initial_of(&name),
                        size: AvatarSize::Px40,
                        colour: UserColour::of(added.contact.account.bytes()),
                    }
                },
                name: beside_number(&added.contact.name).map(|name| rsx! {
                    Untrusted { text: name }
                }),
                number: added.contact.number,
                whole: true,
                if let Some(username) = added.username {
                    p { class: "who-username",
                        Untrusted { text: UserText::new(username.text().to_owned()) }
                    }
                }
                if let Some(chosen) = added.contact.chosen.as_ref().and_then(beside_number) {
                    LabelledName { label: texts().plain(alias::CHOSEN_LINE), name: chosen }
                }
                TrustChip { trust }
            }
            if added.removed > 0 {
                BesideLine {
                    line: texts().words(accept::ACCEPTED_REMOVED, &counted(added.removed)),
                }
            }
            if let Some(line) = nodes_line(added.nodes_changed) {
                BesideLine { line: texts().plain(line) }
            }
            p { class: "who-number-title", "{texts().plain(key::NUMBER_WITH)}" }
            SafetyBlock { number: added.number }
            p { class: "who-note", "{texts().plain(key::SAME_NUMBER)}" }
            match check {
                Check::Idle => rsx! {},
                Check::Done => rsx! {
                    if trust == Trust::Verified {
                        p { class: "who-done", "{texts().plain(key::VERIFIED_DONE)}" }
                    }
                },
                Check::Typing | Check::Checking(_) | Check::Refused(_) => rsx! {
                    Compare { own, number: None, check }
                },
            }
        }
    }
}

/// `true` when the actions of the added card offer to open the comparison.
#[must_use]
pub const fn offers_compare(check: Check, trust: Trust) -> bool {
    match check {
        Check::Idle => true,
        Check::Done => !matches!(trust, Trust::Verified),
        Check::Typing | Check::Checking(_) | Check::Refused(_) => false,
    }
}
