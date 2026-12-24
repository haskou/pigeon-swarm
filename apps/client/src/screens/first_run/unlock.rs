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
use super::{Act, Flow, NoticeBox, Unbuilt, another_store, device_state, forms};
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
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, ready, unlock as notices};
use crate::model::first_run::unlock::offers_restore;
use crate::model::first_run::{LockNote, PasswordDoubt, Problem, Unlock, UnlockState};
use crate::model::shell::strings::password::UNSURE;
use crate::port::first_run::Tier;
use crate::text::common::words as common;
use crate::text::first_run::{finishing as finishing_key, protect as protect_key, unlock as key};
use crate::text::{Message, Texts};

/// The id of the sentence that says why "Unlock" is off while it runs.
pub const UNLOCKING_BODY_ID: &str = "unlocking-body";
/// The id of the status region.
pub const STATUS_ID: &str = "unlock-status";
/// The id of the marker of "Restore from seed".
pub(super) const RESTORE_MARKER: &str = "marker-unlock-restore";
/// The id of the marker of "Link with another device".
const LINK_MARKER: &str = "marker-unlock-link";
/// The id of the marker of "Close Pigeon Swarm".
const CLOSE_MARKER: &str = "marker-unlock-close";

/// The unlock gate in the state `unlock`. `generation` is the key of the
/// password form: a new value gives a new form with an empty field. `locked`
/// is set when the app was locked: the gate says so over the password form.
#[component]
pub fn UnlockView(
    unlock: Unlock,
    generation: u64,
    #[props(default)] locked: Option<LockNote>,
) -> Element {
    let state = unlock.state;
    if let UnlockState::NotRead(unread) | UnlockState::ReadingAgain(unread) = state {
        // Drawn anew when the read ends, so "Try again" takes the focus again.
        return rsx! {
            for reading in [matches!(state, UnlockState::ReadingAgain(_))] {
                device_state::DevicesNotRead { key: "{reading}", unread, reading }
            }
        };
    }
    let replaced = !unlock.takes_a_password()
        && !matches!(state, UnlockState::Unlocking | UnlockState::UnlockingAnyway);
    rsx! {
        GateCard { width: GateWidth::Narrow, inert: unlock.asks_about_the_old_store(),
            {head(unlock)}
            div {
                id: STATUS_ID,
                class: "unlock-status",
                role: "status",
                tabindex: "-1",
                autofocus: replaced,
                {status(state, locked)}
            }
            {rest(unlock, generation)}
        }
        Act { control: Control::UnlockRetry }
        Act { control: Control::UnlockTryAnyway }
        Act { control: Control::UnlockBack }
        Act { control: Control::UnlockRestore }
        Act { control: Control::UnlockLink }
        Act { control: Control::UnlockClose }
        Act { control: Control::UnlockOldStoreGone }
        if unlock.asks_about_the_old_store() {
            another_store::OldStoreGoneDialog {}
        }
    }
}

/// The top of the card: the screen of a lost device key has a title of its
/// own; every other state has the logo, the title of the gate and, when the
/// key file or the opened account named it, the level of protection.
fn head(unlock: Unlock) -> Element {
    let words = texts();
    if unlock.state == UnlockState::KeyLost {
        return rsx! {
            GateTitle { text: words.plain(key::LOST_TITLE), align: Align::Start }
        };
    }
    let level = unlock.tier.map(|tier| level(&words, tier));
    // The design draws no notice of the level over the one of another store.
    let system_login =
        unlock.tier == Some(Tier::SystemLogin) && !another_store_answered(unlock.state);
    rsx! {
        div { class: "hero", Logo {} }
        GateTitle { text: words.plain(key::TITLE), align: Align::Centre }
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

/// `true` for the states of a key store that is not the one of the set-up.
const fn another_store_answered(state: UnlockState) -> bool {
    matches!(
        state,
        UnlockState::AnotherKeyStore { .. } | UnlockState::AskingOldStoreGone
    )
}

/// The chip of the level `tier`, with the words of "This device is protected
/// by". Drawn only for a level the key file or the opened account named,
/// never from a guess.
pub(super) fn level(words: &Texts, tier: Tier) -> (ChipKind, Message, Option<IconName>) {
    match tier {
        Tier::Hardware => (
            ChipKind::Ok,
            words.plain(protect_key::LEVEL_HARDWARE),
            Some(IconName::Lock),
        ),
        Tier::SystemLogin => (
            ChipKind::Line,
            words.plain(ready::tier(tier)),
            Some(IconName::Lock),
        ),
        Tier::PasswordOnly => (
            ChipKind::Warn,
            words.plain(ready::tier(tier)),
            Some(IconName::Alert),
        ),
        Tier::Unrecognised => (ChipKind::Line, words.plain(ready::tier(tier)), None),
    }
}

/// What the gate says after a lock: that the account is closed on this device,
/// or that this device was removed from it; then that a message that was being
/// typed was not kept, and that a message without an answer may not have been
/// sent. In doubt about the password the note of a plain lock gives its place to
/// the one that says which password to try.
fn locked_note(note: LockNote) -> Element {
    let plain = LockNote {
        password: PasswordDoubt::Settled,
        ..note
    } == LockNote::default();
    rsx! {
        if !plain || note.password == PasswordDoubt::Settled {
            {lock_words(note)}
        }
        {doubt_note(Some(note))}
    }
}

/// Which password to try first, over every form that takes one, until an unlock
/// opened the account.
fn doubt_note(locked: Option<LockNote>) -> Element {
    match locked.map(|note| note.password) {
        Some(PasswordDoubt::MayHaveChanged) => rsx! {
            NoticeBox { notice: UNSURE }
        },
        Some(PasswordDoubt::Settled) | None => rsx! {},
    }
}

/// The words about the lock itself.
fn lock_words(note: LockNote) -> Element {
    let words = texts();
    let (kind, icon, title, text) = if note.removed {
        (
            NoteKind::Warn,
            IconName::Alert,
            key::REMOVED_TITLE,
            key::REMOVED_TEXT,
        )
    } else {
        (
            NoteKind::Info,
            IconName::Lock,
            key::LOCKED_TITLE,
            key::LOCKED_TEXT,
        )
    };
    let draft = note.draft_dropped.then_some(key::LOCKED_DRAFT);
    let send = note.send_unanswered.then_some(key::LOCKED_SEND);
    let more = draft.into_iter().chain(send);
    rsx! {
        Note {
            kind,
            icon,
            title: words.plain(title),
            text: words.plain(text),
            more: more.map(|line| words.plain(line)).collect::<Vec<_>>(),
        }
    }
}

/// The words of the status region in each state. `locked` is set after a lock:
/// its note stands over the password form, so it is read before a password is
/// typed. A fault that replaces the form has the region alone, because its
/// notice is about the attempt just made and says what to do now; the note is
/// kept, and "Retry" shows it again with the form. Which password to try first
/// stands over every form.
fn status(state: UnlockState, locked: Option<LockNote>) -> Element {
    let words = texts();
    match state {
        UnlockState::Form { problem } => rsx! {
            if let Some(note) = locked {
                {locked_note(note)}
            }
            GateText { text: words.plain(key::LEAD), align: Align::Centre }
            // The help of a refused password is shown under its field, in a
            // new form; this copy is the one that is announced.
            if problem.is_some() {
                p { class: "for-assistive", "{words.plain(key::WRONG_PASSWORD)}" }
            }
        },
        UnlockState::FormAfterSend => rsx! {
            NoticeBox { notice: notices::CONFIRMED }
        },
        UnlockState::FormTryAnyway { .. } => rsx! {
            Note {
                kind: NoteKind::Warn,
                title: words.plain(key::ANYWAY_TITLE),
                text: words.plain(key::ANYWAY_TEXT),
            }
            {doubt_note(locked)}
        },
        UnlockState::Improving | UnlockState::ImprovingAnyway => rsx! {
            p { class: "gate-heading centered", "{words.plain(key::IMPROVING)}" }
            p { class: "gate-text centered", "{words.plain(key::IMPROVING_BODY)}" }
        },
        UnlockState::Unlocking | UnlockState::UnlockingAnyway => rsx! {
            p { class: "gate-heading centered", "{words.plain(key::UNLOCKING)}" }
            p { class: "gate-text centered", id: UNLOCKING_BODY_ID, "{words.plain(key::UNLOCKING_BODY)}" }
        },
        UnlockState::Opening | UnlockState::OpeningToRead => rsx! {
            GateText { text: words.plain(finishing_key::OPENING), align: Align::Centre }
        },
        UnlockState::MemoryShort { needed, available } => rsx! {
            Note {
                kind: NoteKind::Warn,
                title: words.plain(key::MEMORY_TITLE),
                text: words.words(key::MEMORY_SHORT, &notices::memory(needed, available)),
            }
        },
        UnlockState::AllocFailed => rsx! {
            NoticeBox { notice: notices::ALLOC_FAILED }
        },
        UnlockState::KeyStoreTemporary => rsx! {
            NoticeBox { notice: notices::TEMPORARY }
        },
        UnlockState::AnotherKeyStore { .. } | UnlockState::AskingOldStoreGone => rsx! {
            NoticeBox { notice: notices::ANOTHER_STORE }
        },
        UnlockState::KeyStoreAdapterFault => rsx! {
            NoticeBox { notice: notices::ADAPTER_FAULT }
        },
        UnlockState::KeyOfAnotherBuild => rsx! {
            NoticeBox { notice: notices::ANOTHER_BUILD }
        },
        UnlockState::KeyLost => rsx! {
            NoticeBox { notice: notices::LOST }
        },
        UnlockState::Damaged => rsx! {
            NoticeBox { notice: notices::DAMAGED }
        },
        UnlockState::OpenElsewhere => rsx! {
            GateText { text: words.plain(key::LEAD), align: Align::Centre }
            NoticeBox { notice: notices::OPEN_ELSEWHERE_NOTICE }
            {doubt_note(locked)}
        },
        UnlockState::Unclassified => rsx! {
            GateText { text: words.plain(key::LEAD), align: Align::Centre }
            {doubt_note(locked)}
        },
        // What cannot be read has a card of its own.
        UnlockState::TargetRefused
        | UnlockState::HandOverFailed
        | UnlockState::Opened
        | UnlockState::OpenedToRead
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_) => rsx! {},
    }
}

/// The rest of the card in each state: the form or the controls, the markers
/// of what is not built, and "Restore from seed" where the state offers it.
fn rest(unlock: Unlock, generation: u64) -> Element {
    let words = texts();
    let state = unlock.state;
    let body = match state {
        UnlockState::Form { problem } => rsx! {
            PasswordForm {
                busy: false,
                revealed: unlock.revealed,
                refused: problem.is_some(),
                generation,
            }
            // The attempt that was refused was the one with less memory.
            if problem == Some(Problem::WrongPasswordAfterOneAttempt) {
                GateText { text: words.plain(key::SPENT_LINE), align: Align::Centre }
            }
        },
        UnlockState::FormTryAnyway { .. } => rsx! {
            PasswordForm {
                busy: false,
                revealed: unlock.revealed,
                refused: false,
                anyway: true,
                generation,
            }
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockBack.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(common::BACK),
                    wide: true,
                }
            }
        },
        UnlockState::Unlocking | UnlockState::UnlockingAnyway => rsx! {
            PasswordForm { busy: true, revealed: false, refused: false, generation }
        },
        // The raise has no steps to count: the bar is a native one with no
        // value, so nothing says how far it is.
        UnlockState::Improving | UnlockState::ImprovingAnyway => rsx! {
            progress { class: "meter", "aria-label": words.plain(key::IMPROVING) }
        },
        UnlockState::OpenElsewhere | UnlockState::FormAfterSend => rsx! {
            PasswordForm { busy: false, revealed: unlock.revealed, refused: false, generation }
        },
        UnlockState::Unclassified => rsx! {
            // Not built yet: say why the account did not open.
            Unbuilt { part: notices::WHY_NOT_OPENED, kind: MarkerKind::Panel }
            PasswordForm { busy: false, revealed: unlock.revealed, refused: false, generation }
        },
        UnlockState::MemoryShort { .. }
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::KeyOfAnotherBuild
        | UnlockState::KeyLost => fault_controls(state),
        UnlockState::AnotherKeyStore { old_store_gone } => another_store::controls(old_store_gone),
        // The screen behind the question stays as it was.
        UnlockState::AskingOldStoreGone => another_store::controls(false),
        // Not built yet: open an account on this operating system.
        UnlockState::TargetRefused => rsx! {
            Unbuilt { part: notices::OPEN_ON_THIS_SYSTEM, kind: MarkerKind::Panel }
        },
        // Not built yet: say why the open account did not reach the app.
        UnlockState::HandOverFailed => rsx! {
            Unbuilt { part: notices::WHY_NOT_HANDED, kind: MarkerKind::Panel }
        },
        // No password reads a record that is damaged: there is no form.
        UnlockState::Damaged
        | UnlockState::Opening
        | UnlockState::Opened
        | UnlockState::OpeningToRead
        | UnlockState::OpenedToRead
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_) => rsx! {},
    };
    rsx! {
        {body}
        // Another key store has its own two actions and no word on a password.
        if offers_restore(state) && !another_store_answered(state) {
            div { class: "choices",
                GateText { text: words.plain(key::FORGOT), align: Align::Centre }
                // Not built yet: restore the account from its recovery seed.
                ActionButton {
                    form: Control::UnlockRestore.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(key::RESTORE),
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
    let words = texts();
    match state {
        UnlockState::MemoryShort { .. } => rsx! {
            GateText { text: words.plain(key::RETRY_LINE), align: Align::Centre }
            GateText { text: words.plain(key::TRY_ANYWAY_LINE), align: Align::Centre }
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::RETRY),
                    wide: true,
                }
                ActionButton {
                    form: Control::UnlockTryAnyway.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::TRY_ANYWAY_LABEL),
                    wide: true,
                }
            }
        },
        UnlockState::AllocFailed => rsx! {
            GateText { text: words.plain(key::RETRY_LINE), align: Align::Centre }
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::RETRY),
                    wide: true,
                }
            }
        },
        UnlockState::KeyStoreTemporary => rsx! {
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(common::TRY_AGAIN),
                    wide: true,
                }
                GateText { text: words.plain(key::TEMPORARY_SUPPORT), align: Align::Centre }
            }
        },
        UnlockState::KeyStoreAdapterFault => rsx! {
            GateText { text: words.plain(key::ADAPTER_SUPPORT), align: Align::Centre }
            div { class: "choices",
                // Not built yet: close the app from this screen.
                ActionButton {
                    form: Control::UnlockClose.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::CLOSE_APP_LABEL),
                    wide: true,
                    marker: Some(CLOSE_MARKER),
                }
                Unbuilt { part: notices::CLOSE_APP, anchor: CLOSE_MARKER }
            }
        },
        // Another build has the key: a new try helps only when the store
        // locked in the middle of the last one, so it is not the main action.
        UnlockState::KeyOfAnotherBuild => rsx! {
            div { class: "choices",
                ActionButton {
                    form: Control::UnlockRetry.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::TRY_AGAIN),
                    wide: true,
                }
            }
        },
        // A lost device key: what was kept, and the ways back in. No password
        // field: no password opens a key this computer no longer has.
        UnlockState::KeyLost => rsx! {
            GateText { text: words.plain(key::LOST_BODY), align: Align::Start }
            div { class: "choices",
                // Not built yet: link this device with another device of the account.
                ActionButton {
                    form: Control::UnlockLink.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::LINK),
                    wide: true,
                    marker: Some(LINK_MARKER),
                }
                Unbuilt { part: strings::LINK_DEVICE, anchor: LINK_MARKER }
            }
        },
        UnlockState::Form { .. }
        | UnlockState::FormAfterSend
        | UnlockState::FormTryAnyway { .. }
        | UnlockState::Unlocking
        | UnlockState::UnlockingAnyway
        | UnlockState::Improving
        | UnlockState::ImprovingAnyway
        | UnlockState::AnotherKeyStore { .. }
        | UnlockState::AskingOldStoreGone
        | UnlockState::Damaged
        | UnlockState::Opening
        | UnlockState::OpenElsewhere
        | UnlockState::TargetRefused
        | UnlockState::Unclassified
        | UnlockState::HandOverFailed
        | UnlockState::Opened
        | UnlockState::OpeningToRead
        | UnlockState::OpenedToRead
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_) => rsx! {},
    }
}

/// The password form: one secret field and "Unlock", its one submit. While
/// the backend unlocks the field is a new empty one that takes no text, and
/// "Unlock" stays in place, announced as unavailable and described by the
/// sentence of the status region. After a refused password the field is in
/// its error state, described by its help.
#[component]
fn PasswordForm(
    busy: bool,
    revealed: bool,
    refused: bool,
    #[props(default)] anyway: bool,
    generation: u64,
) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let state = if busy {
        FieldState::Disabled
    } else if refused {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    let help = refused.then(|| words.plain(key::WRONG_PASSWORD));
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
                    label: words.plain(key::PASSWORD_LABEL),
                    shape: SecretShape::Password,
                    revealed,
                    reveal_name: words.plain(common::SHOW_PASSWORD),
                    ontoggle: move |()| flow.toggle(Toggle::Unlock),
                    help: help.clone(),
                    state,
                }
                Button {
                    kind: ButtonKind::Primary,
                    label: words.plain(if anyway { key::ANYWAY_LABEL } else { key::UNLOCK }),
                    wide: true,
                    marker: unavailable,
                }
            }
        }
    }
}
