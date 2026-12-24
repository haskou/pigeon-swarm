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
//! The words name one node, because one was asked. The account number is shown
//! to be compared. It is no live region: the one status region of the card is
//! there from the form on and says only that the node is asked.
//!
//! Each step gives the focus to the title of the card, but for the one with no
//! account, where "Check the seed" has it, and the one of a new folder, where
//! "Back" has it. So the title of a restore that runs,
//! failed or ended is read when it comes, and no other words are spoken.
//!
//! The restore itself, and one that stopped, are drawn in `attempt`, the way out
//! of one that can never be finished in `give_up`, and how to restore beside an
//! account that is in the folder in [`new_folder`].

use dioxus::prelude::*;

use super::handlers::{Control, Toggle};
use super::{Act, Flow, forms};
use crate::components::action::ActionButton;
use crate::components::bullets::Bullets;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::{CodeBox, Help};
use crate::components::doing::{Doing, Work};
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind, NoticeBox};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::model::first_run::strings::restore as notices;
use crate::model::first_run::{Restore, SeedForm, Setup};
use crate::port::first_run::{AccountNumber, FindFault, SeedProblem};
use crate::port::pasted_seed::PastedCopy;
use crate::text::arguments::Numbered;
use crate::text::common::words as common;
use crate::text::first_run::{node, restore as key, spoken as spoken_key};
use crate::text::spoken::SpokenWords;
use crate::text::{Key, Message, NoArgs, UserText};

mod attempt;
mod give_up;
pub mod new_folder;

/// The id of what stands under the seed field after a refusal, which is part of
/// the description of the field.
const SEED_NOTES: &str = "recovery-seed-notes";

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
/// `setup` says whether a restore starts here, or one that stopped is finished or
/// given up.
#[component]
fn SeedFormView(
    form: SeedForm,
    busy: bool,
    generation: u64,
    copy: PastedCopy,
    setup: Setup,
) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let clipboard = words.plain(notices::clipboard(copy));
    let SeedForm {
        problem,
        removed,
        revealed,
    } = form;
    let note = match setup {
        Setup::NewAccount | Setup::Restore => key::NEW_PROFILE_NOTE,
        Setup::StoppedRestore => key::STOPPED_NOTE,
        Setup::GivingUp(_) => key::GIVE_UP_NOTE,
    };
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
        if let Some(because) = removed {
            NoticeBox { notice: notices::removed(because) }
        }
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
                GateText { text: words.plain(note) }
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
                }
            },
        }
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
        Restore::Stopped { .. }
        | Restore::Restoring
        | Restore::Failed { .. }
        | Restore::OpeningSession
        | Restore::SessionFailed(_) => attempt::title(state),
        // Its cards have titles of their own.
        Restore::GiveUp(_) => key::GIVE_UP_QUESTION,
        Restore::NewFolder { from } => new_folder::title(from),
    }
}

/// The number of the step that `state` is, for the title: a new step has a new
/// title, which takes the focus of the control that went with the last step.
/// Show and Hide of the field are no step.
const fn step(state: &Restore) -> u8 {
    match state {
        Restore::Form(_) => 0,
        Restore::Reading => 1,
        Restore::Looking { .. } => 2,
        Restore::Found { .. } => 3,
        Restore::NoAccount { .. } => 4,
        Restore::NodeProblem { .. } => 5,
        Restore::Stopped { .. } => 6,
        // One wait on screen: the title does not change, so it is read once.
        Restore::Restoring | Restore::OpeningSession => 7,
        Restore::Failed { .. } => 8,
        Restore::SessionFailed(_) => 9,
        Restore::NewFolder { .. } => 10,
        Restore::GiveUp(_) => 11,
    }
}

/// The screen in the state `state`. `generation` is the key of the seed form,
/// `copy` what the backend does with a pasted copy of an accepted seed, and
/// `setup` whether a restore starts, or one that stopped is finished or given up.
#[component]
pub fn RestoreView(state: Restore, generation: u64, copy: PastedCopy, setup: Setup) -> Element {
    let words = texts();
    let broad = matches!(
        state,
        Restore::Form(_) | Restore::Reading | Restore::NewFolder { .. }
    );
    let looking = matches!(state, Restore::Looking { .. });
    if let Restore::GiveUp(state) = state {
        return rsx! {
            give_up::GiveUpView { state }
        };
    }
    rsx! {
        GateCard { width: if broad { GateWidth::Broad } else { GateWidth::Regular },
            for step in [step(&state)] {
                GateTitle {
                    key: "{step}-{generation}",
                    text: words.plain(title(&state)),
                    // Without an account "Check the seed" asks for the focus,
                    // and "Back" where a new folder is needed.
                    focus: !matches!(
                        state,
                        Restore::NoAccount { .. } | Restore::NewFolder { .. }
                    ),
                }
            }
            Doing { now: looking.then_some(Work::LookingForAccount) }
            match state {
                Restore::Form(form) => rsx! {
                    SeedFormView { form, busy: false, generation, copy, setup }
                },
                Restore::Reading => rsx! {
                    SeedFormView { form: SeedForm::empty(), busy: true, generation, copy, setup }
                },
                Restore::Looking { number } => rsx! { Looking { number } },
                Restore::Found { number } => rsx! { Found { number } },
                Restore::NoAccount { number } => rsx! { NoAccount { number } },
                Restore::NodeProblem { number, fault } => rsx! { NodeProblem { number, fault } },
                Restore::Stopped { .. } => rsx! { attempt::Stopped {} },
                Restore::Restoring | Restore::OpeningSession => rsx! { attempt::Busy {} },
                Restore::Failed { fault, left } => rsx! { attempt::Failed { fault, left, setup } },
                Restore::SessionFailed(fault) => rsx! { attempt::SessionFailed { fault } },
                Restore::NewFolder { from } => rsx! { new_folder::NewFolder { from } },
                // Drawn above, with cards of its own.
                Restore::GiveUp(_) => rsx! {},
            }
        }
    }
}
