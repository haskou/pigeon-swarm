// SPDX-License-Identifier: AGPL-3.0-only
//! Unlock: the password of the account that is already in the profile folder
//! (design "Unlock and restore", UL-01 to UL-12).
//!
//! Every state is one narrow card drawn by [`UnlockView`], with one status
//! region at the same place in every state. The region holds the words of
//! the state only (the lead, "Unlocking", the notice of a fault, the help of
//! a refused password); it never holds a field, a secret or a control. It is
//! polite by its role and carries no `aria-live` attribute. Where a state
//! replaces the form, the region takes the focus (`tabindex="-1"`, not in the
//! tab order).
//!
//! The password field is a secret field in a form of its own whose one
//! button is "Unlock". Every other control sits in an empty form of its own,
//! so pressing it sends no field. Nothing is heard while the person types:
//! the form is read once, when it is submitted, and then replaced by a new one
//! with an empty field, whatever came of it. While the backend unlocks the
//! field is off and "Unlock" stays in place, announced as unavailable and
//! described by the sentence that says why it takes a moment.
//!
//! The banner of a key protected by the password alone is drawn by the root
//! of the flow, at the top of the window and outside this card.

use dioxus::prelude::*;

use super::handlers::{Control, Toggle};
use super::{Act, Flow, NoticeBox, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::field::FieldState;
use crate::components::gate::{Align, GateCard, GateText, GateTitle, GateWidth};
use crate::components::icon::IconName;
use crate::components::logo::Logo;
use crate::components::marker::MarkerKind;
use crate::components::note::{Note, NoteKind};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::model::first_run::strings::{self, finishing, ready, unlock as text};
use crate::model::first_run::unlock::offers_restore;
use crate::model::first_run::{Problem, Unlock, UnlockState};
use crate::port::first_run::Tier;

/// The fixed name of the Show or Hide control of the password field.
const SHOW_PASSWORD: &str = "Show password";
/// The id of the sentence that says why "Unlock" is off while it runs.
pub const UNLOCKING_BODY_ID: &str = "unlocking-body";
/// The id of the status region.
pub const STATUS_ID: &str = "unlock-status";
/// The id of the marker of "Restore from seed".
const RESTORE_MARKER: &str = "marker-unlock-restore";
/// The id of the marker of "Try anyway".
const TRY_ANYWAY_MARKER: &str = "marker-unlock-try-anyway";
/// The id of the marker of "Link with another device".
const LINK_MARKER: &str = "marker-unlock-link";
/// The id of the marker of "Close Pigeon Swarm".
const CLOSE_MARKER: &str = "marker-unlock-close";

/// The unlock gate in the state `unlock`. `generation` is the key of the
/// password form: a new value gives a new form with an empty field.
#[component]
pub fn UnlockView(unlock: Unlock, generation: u64) -> Element {
    let state = unlock.state;
    let replaced = !unlock.takes_a_password() && state != UnlockState::Unlocking;
    rsx! {
        GateCard { width: GateWidth::Narrow,
            {head(unlock)}
            div {
                id: STATUS_ID,
                class: "unlock-status",
                role: "status",
                tabindex: "-1",
                autofocus: replaced,
                {status(state)}
            }
            {rest(unlock, generation)}
        }
        Act { control: Control::UnlockRetry }
        Act { control: Control::UnlockTryAnyway }
        Act { control: Control::UnlockRestore }
        Act { control: Control::UnlockLink }
        Act { control: Control::UnlockClose }
    }
}

/// The top of the card: the screen of a lost device key has a title of its
/// own; every other state has the logo, the title of the gate and, when the
/// key file or the opened account named it, the level of protection.
fn head(unlock: Unlock) -> Element {
    if unlock.state == UnlockState::KeyLost {
        return rsx! {
            GateTitle { text: text::LOST_TITLE, align: Align::Start }
        };
    }
    let level = unlock.tier.map(level);
    let system_login = unlock.tier == Some(Tier::SystemLogin);
    rsx! {
        div { class: "hero", Logo {} }
        GateTitle { text: text::TITLE, align: Align::Centre }
        if let Some((kind, label, icon)) = level {
            div { class: "level",
                Chip { kind, label, icon }
            }
        }
        if system_login {
            NoticeBox { notice: strings::SYSTEM_LOGIN_NOTICE }
        }
    }
}

/// The chip of the level `tier`, with the words of "This device is protected
/// by". Drawn only for a level the key file or the opened account named,
/// never from a guess.
const fn level(tier: Tier) -> (ChipKind, &'static str, Option<IconName>) {
    let label = ready::tier(tier);
    match tier {
        Tier::SystemLogin => (ChipKind::Line, label, Some(IconName::Lock)),
        Tier::PasswordOnly => (ChipKind::Warn, label, Some(IconName::Alert)),
        Tier::Unrecognised => (ChipKind::Line, label, None),
    }
}

/// The words of the status region in each state.
fn status(state: UnlockState) -> Element {
    match state {
        UnlockState::Form { problem } => rsx! {
            GateText { text: text::LEAD, align: Align::Centre }
            // The help of a refused password is shown under its field, in a
            // new form; this copy is the one that is announced.
            if problem == Some(Problem::WrongPassword) {
                p { class: "for-assistive", "{text::WRONG_PASSWORD}" }
            }
        },
        UnlockState::Unlocking => rsx! {
            p { class: "gate-heading centered", "{text::UNLOCKING}" }
            p { class: "gate-text centered", id: UNLOCKING_BODY_ID, "{text::UNLOCKING_BODY}" }
        },
        UnlockState::Opening => rsx! {
            GateText { text: finishing::OPENING, align: Align::Centre }
        },
        UnlockState::MemoryShort { needed, available } => rsx! {
            Note {
                kind: NoteKind::Warn,
                title: text::MEMORY_TITLE,
                text: text::memory_text(needed, available),
            }
        },
        UnlockState::AllocFailed => rsx! {
            NoticeBox { notice: text::ALLOC_FAILED }
        },
        UnlockState::KeyStoreTemporary => rsx! {
            NoticeBox { notice: text::TEMPORARY }
        },
        UnlockState::KeyStoreAdapterFault => rsx! {
            NoticeBox { notice: text::ADAPTER_FAULT }
        },
        UnlockState::KeyLost => rsx! {
            NoticeBox { notice: text::LOST }
        },
        UnlockState::OpenElsewhere => rsx! {
            GateText { text: text::LEAD, align: Align::Centre }
            NoticeBox { notice: text::OPEN_ELSEWHERE_NOTICE }
        },
        UnlockState::Unclassified => rsx! {
            GateText { text: text::LEAD, align: Align::Centre }
        },
        UnlockState::TargetRefused
        | UnlockState::NoNode
        | UnlockState::HandOverFailed
        | UnlockState::Opened => rsx! {},
    }
}

/// The rest of the card in each state: the form or the controls, the markers
/// of what is not built, and "Restore from seed" where the state offers it.
fn rest(unlock: Unlock, generation: u64) -> Element {
    let state = unlock.state;
    let body = match state {
        UnlockState::Form { problem } => rsx! {
            PasswordForm {
                busy: false,
                revealed: unlock.revealed,
                refused: problem == Some(Problem::WrongPassword),
                generation,
            }
        },
        UnlockState::Unlocking => rsx! {
            PasswordForm { busy: true, revealed: false, refused: false, generation }
        },
        UnlockState::OpenElsewhere => rsx! {
            PasswordForm { busy: false, revealed: unlock.revealed, refused: false, generation }
        },
        UnlockState::Unclassified => rsx! {
            // TODO(PS-1837): say why the account did not open.
            Unbuilt { part: text::WHY_NOT_OPENED, kind: MarkerKind::Panel }
            PasswordForm { busy: false, revealed: unlock.revealed, refused: false, generation }
        },
        UnlockState::MemoryShort { .. }
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::KeyLost => fault_controls(state),
        // TODO(PS-1475): open an account on this operating system.
        UnlockState::TargetRefused => rsx! {
            Unbuilt { part: text::OPEN_ON_THIS_SYSTEM, kind: MarkerKind::Panel }
        },
        // TODO(PS-1813): open the chats after an unlock with no saved node.
        UnlockState::NoNode => rsx! {
            Unbuilt { part: text::NO_SAVED_NODE, kind: MarkerKind::Panel }
        },
        // TODO(PS-1837): say why the open account did not reach the app.
        UnlockState::HandOverFailed => rsx! {
            Unbuilt { part: text::WHY_NOT_HANDED, kind: MarkerKind::Panel }
        },
        UnlockState::Opening | UnlockState::Opened => rsx! {},
    };
    rsx! {
        {body}
        if offers_restore(state) {
            div { class: "choices",
                GateText { text: text::FORGOT, align: Align::Centre }
                // TODO(PS-1819): restore the account from its recovery seed.
                ActionButton {
                    form: Control::UnlockRestore.form(),
                    kind: ButtonKind::Ghost,
                    label: text::RESTORE,
                    wide: true,
                    marker: Some(RESTORE_MARKER),
                }
                Unbuilt { part: strings::RESTORE_FROM_SEED, anchor: RESTORE_MARKER }
            }
        }
    }
}

/// The controls of a fault screen that replaced the form.
fn fault_controls(state: UnlockState) -> Element {
    match state {
        UnlockState::MemoryShort { .. } => rsx! {
            GateText { text: text::RETRY_LINE, align: Align::Centre }
            GateText { text: text::TRY_ANYWAY_LINE, align: Align::Centre }
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: text::RETRY,
                    wide: true,
                }
                // TODO(PS-1837): one attempt with less free memory.
                ActionButton {
                    form: Control::UnlockTryAnyway.form(),
                    kind: ButtonKind::Neutral,
                    label: text::TRY_ANYWAY_LABEL,
                    wide: true,
                    marker: Some(TRY_ANYWAY_MARKER),
                }
                Unbuilt { part: text::TRY_ANYWAY, anchor: TRY_ANYWAY_MARKER }
            }
        },
        UnlockState::AllocFailed => rsx! {
            GateText { text: text::RETRY_LINE, align: Align::Centre }
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: text::RETRY,
                    wide: true,
                }
            }
        },
        UnlockState::KeyStoreTemporary => rsx! {
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: strings::TRY_AGAIN,
                    wide: true,
                }
                GateText { text: text::TEMPORARY_SUPPORT, align: Align::Centre }
            }
        },
        UnlockState::KeyStoreAdapterFault => rsx! {
            GateText { text: text::ADAPTER_SUPPORT, align: Align::Centre }
            div { class: "choices",
                // TODO(PS-1837): close the app from this screen.
                ActionButton {
                    form: Control::UnlockClose.form(),
                    kind: ButtonKind::Neutral,
                    label: text::CLOSE_APP_LABEL,
                    wide: true,
                    marker: Some(CLOSE_MARKER),
                }
                Unbuilt { part: text::CLOSE_APP, anchor: CLOSE_MARKER }
            }
        },
        // A lost device key: what was kept, and the ways back in. No password
        // field: no password opens a key this computer no longer has.
        UnlockState::KeyLost => rsx! {
            GateText { text: text::LOST_BODY, align: Align::Start }
            div { class: "choices",
                // TODO(PS-053): link this device with another device of the account.
                ActionButton {
                    form: Control::UnlockLink.form(),
                    kind: ButtonKind::Neutral,
                    label: text::LINK,
                    wide: true,
                    marker: Some(LINK_MARKER),
                }
                Unbuilt { part: strings::LINK_DEVICE, anchor: LINK_MARKER }
            }
        },
        UnlockState::Form { .. }
        | UnlockState::Unlocking
        | UnlockState::Opening
        | UnlockState::OpenElsewhere
        | UnlockState::TargetRefused
        | UnlockState::Unclassified
        | UnlockState::NoNode
        | UnlockState::HandOverFailed
        | UnlockState::Opened => rsx! {},
    }
}

/// The password form: one secret field and "Unlock", its one submit. While
/// the backend unlocks the field is a new empty one that takes no text, and
/// "Unlock" stays in place, announced as unavailable and described by the
/// sentence of the status region. After a refused password the field is in
/// its error state, described by its help.
#[component]
fn PasswordForm(busy: bool, revealed: bool, refused: bool, generation: u64) -> Element {
    let flow = use_context::<Flow>();
    let state = if busy {
        FieldState::Disabled
    } else if refused {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    let help = refused.then(|| text::WRONG_PASSWORD.to_owned());
    let unavailable = busy.then_some(UNLOCKING_BODY_ID);
    rsx! {
        // One keyed item: a new generation replaces the form, so its field
        // comes back empty.
        for generation in std::iter::once(generation) {
            form {
                key: "{generation}",
                id: Control::UnlockSubmit.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::UnlockSubmit, &event),
                SecretField {
                    name: forms::PASSWORD,
                    label: text::PASSWORD_LABEL,
                    shape: SecretShape::Password,
                    revealed,
                    reveal_name: SHOW_PASSWORD,
                    ontoggle: move |()| flow.toggle(Toggle::Unlock),
                    help: help.clone(),
                    state,
                }
                Button {
                    kind: ButtonKind::Primary,
                    label: text::UNLOCK,
                    wide: true,
                    marker: unavailable,
                }
            }
        }
    }
}
