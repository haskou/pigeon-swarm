// SPDX-License-Identifier: AGPL-3.0-only
//! Restore from your recovery seed: the seed is typed, and the one node the
//! person chose is asked for its account.
//!
//! The seed goes into one secret field of a form that is replaced after every
//! submit, so the field is empty again whatever came of it, and a line says so.
//! The line about the clipboard stands under the field before a submit and
//! beside each refusal. It says what the backend does with a pasted copy, and
//! never that the clipboard is clear.
//!
//! The words name one node, because one was asked, and say nothing of a
//! restore, because none is built. The account number is shown to be compared.
//! It is no live region: the one status region of the card is there from the
//! form on and says only that the node is asked.

use dioxus::prelude::*;

use super::handlers::{Control, Toggle};
use super::ready::spoken;
use super::{Act, Flow, NoticeBox, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::{CodeBox, Help};
use crate::components::doing::{Doing, Work};
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, restore as notices};
use crate::model::first_run::{Restore, SeedForm};
use crate::port::first_run::{AccountNumber, FindFault, SeedProblem};
use crate::port::pasted_seed::PastedCopy;
use crate::text::arguments::Numbered;
use crate::text::common::words as common;
use crate::text::first_run::{node, restore as key, spoken as spoken_key};
use crate::text::spoken::SpokenWords;
use crate::text::{Key, Message, NoArgs, UserText};

/// The id of what stands under the seed field after a refusal, which is part of
/// the description of the field.
const SEED_NOTES: &str = "recovery-seed-notes";
/// The id of the marker of "Yes, this is my account".
const CONFIRM_MARKER: &str = "restore-confirm-marker";

/// The groups whose check letter does not fit, one item for each.
#[component]
fn GroupList(problem: SeedProblem) -> Element {
    let words = texts();
    let SeedProblem::Groups(groups) = problem else {
        return rsx! {};
    };
    let items = groups
        .numbers()
        .iter()
        .map(|group| {
            let number = notices::number(*group);
            words.words(spoken_key::GROUP, &Numbered { number })
        })
        .collect::<Vec<_>>();
    rsx! {
        Bullets { items }
    }
}

/// The form of the typed seed. `generation` is its key: a new value gives a new
/// form with an empty field. `busy` draws it off while the seed is read.
#[component]
fn SeedFormView(form: SeedForm, busy: bool, generation: u64, copy: PastedCopy) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let clipboard = words.plain(notices::clipboard(copy));
    let SeedForm { problem, revealed } = form;
    let help = problem.as_ref().map(notices::problem).map_or_else(
        || clipboard.clone(),
        |problem| match problem {
            notices::Problem::Plain(help) => words.plain(help),
            notices::Problem::Character(place) => words.words(key::CHARACTER_HELP, &place),
            notices::Problem::Groups(count) => words.words(key::GROUPS_HELP, &count),
        },
    );
    let state = if busy {
        FieldState::Disabled
    } else if problem.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        GateText { text: words.plain(key::BODY) }
        // One keyed item: a new generation replaces the form, so its field
        // comes back empty.
        for generation in std::iter::once(generation) {
            form {
                key: "{generation}",
                id: Control::RestoreContinue.form(),
                // Continue is drawn off while the field is empty.
                class: "stack gated",
                onsubmit: move |event: FormEvent| flow.submit(Control::RestoreContinue, &event),
                SecretField {
                    name: forms::RECOVERY_SEED,
                    label: words.plain(key::SEED_LABEL),
                    shape: SecretShape::WholeSeed,
                    revealed,
                    reveal_name: words.plain(key::SHOW_SEED),
                    ontoggle: move |()| flow.toggle(Toggle::Seed),
                    placeholder: words.plain(key::SEED_PLACEHOLDER),
                    help: help.clone(),
                    state,
                    notes: problem.is_some().then_some(SEED_NOTES),
                }
                if let Some(problem) = problem.clone() {
                    div { class: "field", id: SEED_NOTES,
                        GroupList { problem }
                        p { class: "field-help", "{words.plain(key::FIELD_CLEARED)}" }
                        p { class: "field-help", "{clipboard}" }
                    }
                }
                GateText { text: words.plain(key::NEW_PROFILE_NOTE) }
                Footer {
                    start: rsx! {
                        ActionButton {
                            form: Control::RestoreBack.form(),
                            kind: ButtonKind::Ghost,
                            label: words.plain(common::BACK),
                            busy,
                        }
                    },
                    end: rsx! {
                        Button {
                            kind: ButtonKind::Primary,
                            label: words.plain(if busy { key::READING } else { common::CONTINUE }),
                            busy,
                        }
                    },
                }
            }
        }
        Act { control: Control::RestoreBack }
    }
}

/// The account number of the typed seed, as the account library writes it.
#[component]
fn NumberBox(number: AccountNumber) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    rsx! {
        CodeBox {
            label: words.plain(key::NUMBER_LABEL),
            value: UserText::new(number.text().to_owned()),
            spoken: UserText::new(spoken(number.text(), &spoken_words)),
            spoken_lang: spoken_words.language().tag(),
            help: Help::Words(Message::empty()),
        }
    }
}

/// The node is asked. The bar has no value: nothing says how far it is.
#[component]
fn Looking(number: AccountNumber) -> Element {
    let words = texts();
    let title = words.plain(key::LOOKING_TITLE);
    rsx! {
        NumberBox { number }
        progress { class: "meter", "aria-label": title }
    }
}

/// The node has the account: the number is compared before anything is made.
#[component]
fn Found(number: AccountNumber) -> Element {
    let words = texts();
    rsx! {
        GateText { text: words.plain(key::FOUND_BODY) }
        NumberBox { number }
        Chip {
            kind: ChipKind::Ok,
            label: words.plain(key::FOUND_LINE),
            icon: Some(IconName::Check),
        }
        Footer {
            start: rsx! {
                ActionButton {
                    form: Control::RestoreBack.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(key::NO),
                }
            },
            end: rsx! {
                ActionButton {
                    form: Control::RestoreConfirm.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::YES),
                    marker: Some(CONFIRM_MARKER),
                }
            },
        }
        // Not built yet: make the profile of the account that was found.
        Unbuilt { part: strings::RESTORE_FROM_SEED, anchor: CONFIRM_MARKER }
        Act { control: Control::RestoreBack }
        Act { control: Control::RestoreConfirm }
    }
}

/// The node has no account for the seed. The seed is checked first: a typo gives
/// another valid number. There is no way on without an account.
#[component]
fn NoAccount(number: AccountNumber) -> Element {
    let words = texts();
    rsx! {
        Note { kind: NoteKind::Warn, text: words.plain(key::NONE_TEXT) }
        NumberBox { number }
        Footer {
            end: rsx! {
                ActionButton {
                    form: Control::RestoreBack.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::CHECK_SEED),
                    autofocus: true,
                }
                ActionButton {
                    form: Control::RestoreAnotherNode.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(node::CHOOSE_ANOTHER),
                }
            },
        }
        Act { control: Control::RestoreBack }
        Act { control: Control::RestoreAnotherNode }
    }
}

/// The node gave no answer about the account: why, and the two ways on. The one
/// that can help comes first.
#[component]
fn NodeProblem(number: AccountNumber, fault: FindFault) -> Element {
    let words = texts();
    let again = (Control::RestoreTryAgain, common::TRY_AGAIN);
    let another = (Control::RestoreAnotherNode, node::CHOOSE_ANOTHER);
    let (first, second) = if notices::another_node_first(fault) {
        (another, again)
    } else {
        (again, another)
    };
    rsx! {
        NoticeBox { notice: notices::fault(fault) }
        GateText { text: words.plain(key::NOTHING_CHANGED) }
        NumberBox { number }
        Footer {
            start: rsx! {
                ActionButton {
                    form: Control::RestoreBack.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(common::BACK),
                }
            },
            end: rsx! {
                ActionButton {
                    form: first.0.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(first.1),
                }
                ActionButton {
                    form: second.0.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(second.1),
                }
            },
        }
        Act { control: Control::RestoreBack }
        Act { control: Control::RestoreTryAgain }
        Act { control: Control::RestoreAnotherNode }
    }
}

/// The title of the card in the state `state`.
const fn title(state: &Restore) -> Key<NoArgs> {
    match state {
        Restore::Form(_) | Restore::Reading => key::TITLE,
        Restore::Looking { .. } | Restore::NodeProblem { .. } => key::LOOKING_TITLE,
        Restore::Found { .. } => key::FOUND_TITLE,
        Restore::NoAccount { .. } => key::NONE_TITLE,
    }
}

/// The screen in the state `state`. `generation` is the key of the seed form and
/// `copy` what the backend does with a pasted copy of an accepted seed.
#[component]
pub fn RestoreView(state: Restore, generation: u64, copy: PastedCopy) -> Element {
    let words = texts();
    let types = matches!(state, Restore::Form(_) | Restore::Reading);
    let looking = matches!(state, Restore::Looking { .. });
    rsx! {
        GateCard { width: if types { GateWidth::Broad } else { GateWidth::Regular },
            GateTitle { text: words.plain(title(&state)) }
            Doing { now: looking.then_some(Work::LookingForAccount) }
            match state {
                Restore::Form(form) => rsx! {
                    SeedFormView { form, busy: false, generation, copy }
                },
                Restore::Reading => rsx! {
                    SeedFormView { form: SeedForm::empty(), busy: true, generation, copy }
                },
                Restore::Looking { number } => rsx! { Looking { number } },
                Restore::Found { number } => rsx! { Found { number } },
                Restore::NoAccount { number } => rsx! { NoAccount { number } },
                Restore::NodeProblem { number, fault } => rsx! { NodeProblem { number, fault } },
            }
        }
    }
}
