// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a device that was removed from its account: the screen that says
//! so ([`notice`]), the stored chats, for reading only ([`reading`]), and the
//! deletion of the account data ([`deletion`]).
//!
//! [`RemovedScreen`] is its root, in the place of the shell. It holds the chat
//! backend as [`StoredChats`], so no view under it can start, send or ask
//! anything, and it runs no loop: nothing arrives on a removed device. Nothing
//! is read before the person asks for the chats, and nothing is deleted without
//! the password.

use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::action::ActionForm;
use crate::components::dialog::use_focus_return;
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::protection_banner;
use crate::model::removed::{
    Deletion, DeletionEvent, Outcome, Page, Removed, RemovedEffect, RemovedEvent,
};
use crate::model::shell::MessageKey;
use crate::port::chat::{AccountKey, StoredChats};
use crate::port::first_run::Tier;
use crate::removed_driver;
use crate::screens::first_run::forms::take_password;
use crate::screens::first_run::top_row;
use crate::screens::locking::LockingPage;
use crate::screens::shell::{ChatHandle, OffsetHandle, use_previews, use_senders};
use crate::shell_secret::{Asked, ShellCarried};

pub mod deletion;
pub mod notice;
pub mod reading;

#[cfg(test)]
mod tests;

/// The id of the root element.
pub const REMOVED_ROOT: &str = "removed";

/// A control of these screens. Each one is the submit button of a form without
/// a field, or the Show control of the password. None sends, adds or links
/// anything, and none deletes: that is the submit of the form with the password
/// ([`deletion::DELETE_FORM`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedControl {
    /// "Read the messages on this device".
    Read,
    /// "Back" to the screen that says that the device was removed.
    Back,
    /// "Lock Pigeon Swarm".
    Lock,
    /// "Show older messages".
    Older,
    /// "Show more of it" under a message that is not drawn whole.
    MoreText(MessageKey),
    /// "Show more contacts".
    More,
    /// The row of a contact.
    Chat(AccountKey),
    /// "Delete the account data" on the notice, which opens the question.
    Offer,
    /// "Keep it".
    Keep,
    /// Show or Hide of the password.
    Reveal,
    /// "Continue" after a deletion that ended.
    Continue,
    /// "Try again" after a deletion that ended.
    Again,
    /// "Close Pigeon Swarm" after a deletion that did not finish.
    Close,
}

impl RemovedControl {
    /// Every control but the rows, the ones under a message and Show.
    pub const FIXED: [Self; 10] = [
        Self::Read,
        Self::Back,
        Self::Lock,
        Self::Older,
        Self::More,
        Self::Offer,
        Self::Keep,
        Self::Continue,
        Self::Again,
        Self::Close,
    ];

    /// The id of the form of this control. A row has the id of its place in
    /// the list, and names no contact.
    #[must_use]
    pub const fn form(self) -> Option<&'static str> {
        match self {
            Self::Read => Some("removed-read"),
            Self::Back => Some("removed-back"),
            Self::Lock => Some("removed-lock"),
            Self::Older => Some("removed-older"),
            Self::More => Some("removed-more"),
            Self::Offer => Some("removed-delete-offer"),
            Self::Keep => Some("removed-delete-keep"),
            Self::Continue => Some("removed-delete-continue"),
            Self::Again => Some("removed-delete-again"),
            Self::Close => Some("removed-delete-close"),
            Self::MoreText(_) | Self::Chat(_) | Self::Reveal => None,
        }
    }

    /// What a press of this control is for the model.
    #[must_use]
    pub const fn event(self) -> RemovedEvent {
        match self {
            Self::Read => RemovedEvent::ReadPressed,
            Self::Back => RemovedEvent::BackPressed,
            Self::Lock => RemovedEvent::LockPressed,
            Self::Older => RemovedEvent::OlderPressed,
            Self::MoreText(message) => RemovedEvent::MoreTextPressed(message),
            Self::More => RemovedEvent::MorePressed,
            Self::Chat(account) => RemovedEvent::ChatPressed(account),
            Self::Offer => RemovedEvent::Deletion(DeletionEvent::OfferPressed),
            Self::Keep => RemovedEvent::Deletion(DeletionEvent::KeepPressed),
            Self::Reveal => RemovedEvent::Deletion(DeletionEvent::RevealPressed),
            Self::Continue => RemovedEvent::Deletion(DeletionEvent::ContinuePressed),
            Self::Again => RemovedEvent::Deletion(DeletionEvent::AgainPressed),
            Self::Close => RemovedEvent::Deletion(DeletionEvent::ClosePressed),
        }
    }
}

/// The way from a control to the root of these screens.
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    press: Callback<RemovedControl>,
    confirm: Callback<Rc<FormData>>,
    stood: Callback<()>,
}

impl Reader {
    /// The press of `control`.
    pub(crate) fn press(self, control: RemovedControl) {
        self.press.call(control);
    }

    /// The submit of the form with the password that confirms the deletion.
    fn confirm(self, event: &FormEvent) {
        self.confirm.call(event.data());
    }

    /// The question before the deletion stood long enough to be read.
    fn stood(self) {
        self.stood.call(());
    }
}

/// What a submit of the form with the password asks for. The typed text goes on
/// only beside the effect that takes it; when the model refuses the submit it is
/// dropped here.
fn confirmed(
    form: &FormData,
    apply: impl FnOnce(RemovedEvent) -> Outcome,
) -> Option<Asked<RemovedEffect>> {
    let password = take_password(form);
    let typed = !password.is_empty();
    match apply(RemovedEvent::Deletion(DeletionEvent::Confirmed { typed })) {
        Outcome::Moved(effect @ RemovedEffect::DeleteProfile) => Some(Asked {
            effect,
            carried: ShellCarried::Deletion(password),
        }),
        Outcome::Moved(effect) => Some(effect.into()),
        Outcome::Refused(_) => None,
    }
}

/// The empty form of a control with a fixed form id. Its button sits anywhere
/// on the screen and names this form.
#[component]
pub(crate) fn Fixed(control: RemovedControl) -> Element {
    let reader = use_context::<Reader>();
    let Some(id) = control.form() else {
        return rsx! {};
    };
    rsx! {
        ActionForm { id, onsubmit: move |_| reader.press(control) }
    }
}

/// The app of a removed device, over the chat backend of the root context.
/// `tier` is the protection of this device, for its banner. `unreadable` is set when the changes of
/// the own devices cannot be read, and says whether they are read again now.
/// `on_lock` runs when the account begins to close, or is closed by its
/// deletion, and `on_locked` once it is locked and the model holds nothing of
/// it. `on_deleted` runs once the account data is gone, `on_again` when the
/// folder is to be read again after another end, and `on_close` when the person
/// closes the app.
#[component]
pub fn RemovedScreen(
    tier: Option<Tier>,
    #[props(default)] unreadable: Option<bool>,
    #[props(default)] on_lock: Callback<()>,
    #[props(default)] on_locked: Callback<LockNote>,
    #[props(default)] on_deleted: Callback<()>,
    #[props(default)] on_again: Callback<()>,
    #[props(default)] on_close: Callback<()>,
) -> Element {
    let removed = use_signal(Removed::new);
    rsx! {
        RemovedView { removed, tier, unreadable, on_lock, on_locked, on_deleted, on_again, on_close }
    }
}

/// The page of the model `removed` that is open, under the row of the banner
/// and the development notice; the page of the lock while the account closes.
#[component]
pub fn RemovedView(
    removed: Signal<Removed>,
    tier: Option<Tier>,
    #[props(default)] unreadable: Option<bool>,
    #[props(default)] on_lock: Callback<()>,
    #[props(default)] on_locked: Callback<LockNote>,
    #[props(default)] on_deleted: Callback<()>,
    #[props(default)] on_again: Callback<()>,
    #[props(default)] on_close: Callback<()>,
) -> Element {
    let mut removed = removed;
    let backend = use_context::<ChatHandle>().0;
    let offsets = use_context::<OffsetHandle>().0;
    let previews = use_previews().value();
    let senders = use_senders().value();
    // The run takes the place of the question, which can come back after it.
    let open = matches!(
        removed.read().deletion,
        Deletion::Asking(_) | Deletion::Running(_)
    );
    let focus = use_focus_return(open);
    use_context_provider(|| focus);
    let apply = use_callback(move |event: RemovedEvent| {
        let outcome = removed.write().apply(event);
        match outcome {
            Outcome::Moved(RemovedEffect::Lock | RemovedEffect::AccountClosed) => on_lock.call(()),
            Outcome::Moved(RemovedEffect::ReturnToUnlock) => on_locked.call(LockNote::default()),
            Outcome::Moved(RemovedEffect::ReturnToStart) => {
                on_lock.call(());
                on_deleted.call(());
            }
            Outcome::Moved(RemovedEffect::ReadFolderAgain) => on_again.call(()),
            Outcome::Moved(RemovedEffect::CloseApp) => on_close.call(()),
            Outcome::Moved(_) | Outcome::Refused(_) => {}
        }
        outcome
    });
    let perform = use_callback(move |asked: Asked<RemovedEffect>| {
        let chats = StoredChats::of(backend.clone());
        spawn(removed_driver::run(
            move |event| apply.call(event),
            chats,
            asked,
        ));
    });
    let press = use_callback(move |control: RemovedControl| {
        focus.pressed(control.form());
        if let Outcome::Moved(effect) = apply.call(control.event()) {
            perform.call(effect.into());
        }
    });
    let confirm = use_callback(move |form: Rc<FormData>| {
        if let Some(asked) = confirmed(&form, |event| apply.call(event)) {
            perform.call(asked);
        }
    });
    let stood = use_callback(move |()| {
        apply.call(RemovedEvent::Deletion(DeletionEvent::WaitOver));
    });
    use_context_provider(|| Reader {
        press,
        confirm,
        stood,
    });

    let state = removed.read().clone();
    if state.is_locking() {
        return rsx! { LockingPage {} };
    }
    rsx! {
        div { id: REMOVED_ROOT, class: "shell",
            {top_row(protection_banner(tier))}
            match (state.deletion, state.page) {
                (Deletion::Running(_), _) => rsx! { deletion::DeletingPage {} },
                (Deletion::Ended(end), _) => rsx! { deletion::EndedPage { end } },
                (_, Page::Reading) => {
                    reading::reading_view(&state, offsets.as_ref(), previews, senders)
                },
                (deletion, Page::Notice) => rsx! {
                    notice::RemovedNotice { unreadable, question: deletion.question() }
                },
            }
        }
    }
}
