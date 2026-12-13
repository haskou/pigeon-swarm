// SPDX-License-Identifier: AGPL-3.0-only
//! "Who is this": the account a result or a card names, before the add; and
//! the contact just added, with the safety number ("Who is this, with the
//! number").
//!
//! Before the add nothing is stored and every account is "Not verified".
//! After it the chip is the trust the account library stores, never a guess.

use dioxus::prelude::*;

use super::compare::Compare;
use super::parts::{Fingerprint, FramedLine, SafetyBlock, TrustChip};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::IconName;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::add::{NOT_VERIFIED, add_fault};
use crate::model::shell::strings::trust::{NUMBER_WITH, SAME_NUMBER, VERIFIED_DONE};
use crate::model::shell::{AddStep, Check};
use crate::port::chat::{Added, Trust};
use crate::screens::shell::bridge::NoticeBox;

/// An account before the add: its name when a search found it, its
/// fingerprint, and the refusal of an add that failed. `colour` is the colour
/// of the account, which fills the avatar.
#[component]
pub fn Preview(name: Option<String>, hex: String, colour: UserColour, step: AddStep) -> Element {
    let initial = name.as_deref().map_or_else(|| "#".to_owned(), initial_of);
    rsx! {
        div { class: "who",
            div { class: "who-head",
                Avatar { initial, size: AvatarSize::Px40, colour }
                if let Some(name) = name {
                    h3 { class: "who-name",
                        Untrusted { text: name }
                    }
                }
                Chip { kind: ChipKind::Warn, label: NOT_VERIFIED, icon: IconName::Alert }
            }
            Fingerprint { hex }
            if let AddStep::Refused(fault) = step {
                NoticeBox { notice: add_fault(fault) }
            }
        }
    }
}

/// The contact just added, with the safety number and the comparison.
#[component]
pub fn AddedView(added: Added, check: Check) -> Element {
    let name = added.contact.name.text().to_owned();
    let trust = added.contact.trust;
    rsx! {
        div { class: "who",
            div { class: "who-head",
                Avatar {
                    initial: initial_of(&name),
                    size: AvatarSize::Px40,
                    colour: UserColour::of(added.contact.account.bytes()),
                }
                h3 { class: "who-name",
                    Untrusted { text: name.clone() }
                }
                if let Some(username) = added.username {
                    p { class: "who-username",
                        Untrusted { text: username.text().to_owned() }
                    }
                }
                TrustChip { trust }
            }
            Fingerprint { hex: added.contact.hex.digits().to_owned() }
            p { class: "who-number-title",
                FramedLine { framed: NUMBER_WITH, name: name.clone() }
            }
            SafetyBlock { number: added.number }
            p { class: "who-note",
                FramedLine { framed: SAME_NUMBER, name: name.clone() }
            }
            match check {
                Check::Idle => rsx! {},
                Check::Done => rsx! {
                    if trust == Trust::Verified {
                        p { class: "who-done",
                            FramedLine { framed: VERIFIED_DONE, name }
                        }
                    }
                },
                Check::Typing | Check::Checking | Check::Refused(_) => rsx! {
                    Compare { name, number: None, check }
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
        Check::Typing | Check::Checking | Check::Refused(_) => false,
    }
}
