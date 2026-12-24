// SPDX-License-Identifier: AGPL-3.0-only
//! "Who is this": the account a result or a card names, before the add; and
//! the contact just added, with the safety number ("Who is this, with the
//! number").
//!
//! Before the add nothing is stored and every account is "Not verified". After an
//! add that was refused because the keys of the account changed, the chip says so
//! until the number was compared; it never says "Verified" before the add.
//! After it the chip is the trust the account library stores, never a guess. The
//! name, the account number and the chip stand in one box.

use dioxus::prelude::*;

use super::compare::Compare;
use super::parts::{
    LabelledName, NameNoteBox, NotOfficialChip, SafetyBlock, TrustChip, Who, beside_number,
};
use super::requests::{BesideLine, RequestChip};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::note::{NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::shell::official::{FOUND_TRUST, is_marked, is_sender_marked};
use crate::model::shell::strings::SHARED_NAME;
use crate::model::shell::strings::add::{KEYS_COMPARE, add_fault, nodes_line, number_fault};
use crate::model::shell::strings::requests::counted;
use crate::model::shell::{AddKeys, AddStep, Check, NoteSays, Number};
use crate::port::chat::{Added, ContactName, RequestTrust, Trust};
use crate::port::first_run::AccountNumber;
use crate::text::UserText;
use crate::text::requests::accept;
use crate::text::shell::{add, alias, trust as key};

/// An account before the add: its username when a search found it, its account
/// `number`, and the refusal of an add that failed. `colour` is the colour of the
/// account, which fills the avatar. `keys` is what is known of its keys. `compares`
/// when the add was refused until the number is compared on the message request of
/// the person; otherwise it is compared here, with `own`, the own name as the
/// person sees it. `says` is the note on the name.
#[component]
pub fn Preview(
    name: Option<ContactName>,
    number: AccountNumber,
    colour: UserColour,
    step: AddStep,
    keys: Option<AddKeys>,
    compares: bool,
    own: Option<UserText>,
    #[props(default)] says: NoteSays,
) -> Element {
    // A number that matched frees the name, as it does for a message request.
    let marked = name.as_ref().is_some_and(|name| match keys {
        None => is_marked(Some(FOUND_TRUST), name),
        Some(AddKeys::Changed) => is_marked(Some(Trust::KeysChangedNotVerified), name),
        Some(AddKeys::Compared) => is_sender_marked(RequestTrust::Compared, name),
    });
    let name = name.map(|name| UserText::new(name.text().to_owned()));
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
                match keys {
                    None => rsx! {
                        TrustChip { trust: FOUND_TRUST }
                    },
                    Some(AddKeys::Changed) => rsx! {
                        TrustChip { trust: Trust::KeysChangedNotVerified }
                    },
                    Some(AddKeys::Compared) => rsx! {
                        RequestChip { trust: RequestTrust::Compared }
                    },
                }
                if marked {
                    NotOfficialChip {}
                }
            }
            if name.is_some() {
                NameNoteBox { says }
            }
            match step {
                AddStep::Refused(fault) => rsx! {
                    NoticeBox { notice: if compares { KEYS_COMPARE } else { add_fault(fault) } }
                },
                AddStep::Comparing { number, check } => rsx! {
                    CompareFirst { own, number, check }
                },
                AddStep::Preview | AddStep::Adding(_) if keys == Some(AddKeys::Compared) => rsx! {
                    NoteLine {
                        kind: NoteKind::Info,
                        text: texts().plain(add::COMPARE_MATCHED),
                    }
                },
                AddStep::Preview | AddStep::Adding(_) => rsx! {},
            }
        }
    }
}

/// The comparison of the number of an account before it is added, with its
/// `number` as far as that is known.
#[component]
fn CompareFirst(own: Option<UserText>, number: Number, check: Check) -> Element {
    let shown = match &number {
        Number::Shown(number) => Some(number.clone()),
        Number::Hidden | Number::Loading(_) | Number::Failed(_) => None,
    };
    rsx! {
        match number {
            Number::Hidden | Number::Loading(_) => rsx! {
                p { class: "details-loading", "{texts().plain(key::NUMBER_LOADING)}" }
            },
            Number::Failed(fault) => rsx! {
                NoticeBox { notice: number_fault(fault) }
            },
            Number::Shown(_) => rsx! {},
        }
        Compare { own, number: shown, check, before_add: true }
    }
}

/// The contact just added, with the safety number and the comparison, how many
/// messages of its request the add deleted, when it deleted any, and that its
/// card changed the way to it, when it did. `own` is the own name as the contact
/// sees it, and `shared` says that another contact has a name like this one.
#[component]
pub fn AddedView(added: Added, check: Check, own: Option<UserText>, shared: bool) -> Element {
    let name = UserText::new(added.contact.name.text().to_owned());
    let trust = added.contact.trust;
    // The alias is never one of them: the user of this device typed it.
    let marked = [&added.username, &added.contact.chosen]
        .into_iter()
        .flatten()
        .chain([&added.contact.name])
        .any(|name| is_marked(Some(trust), name));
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
                if marked {
                    NotOfficialChip {}
                }
            }
            if shared {
                NoticeBox { notice: SHARED_NAME }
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
