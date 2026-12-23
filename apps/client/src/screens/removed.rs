// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a device that was removed from its account: the screen that says
//! so ([`notice`]) and the stored chats, for reading only ([`reading`]).
//!
//! [`RemovedScreen`] is its root, in the place of the shell. It holds the chat
//! backend as [`StoredChats`], so no view under it can start, send or ask
//! anything, and it runs no loop: nothing arrives on a removed device. Nothing
//! is read before the person asks for the chats.

use dioxus::prelude::*;

use crate::components::action::ActionForm;
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::PASSWORD_ONLY_BANNER;
use crate::model::removed::{Outcome, Page, Removed, RemovedEffect, RemovedEvent};
use crate::model::shell::MessageKey;
use crate::port::chat::{AccountKey, StoredChats};
use crate::port::first_run::Tier;
use crate::removed_driver;
use crate::screens::first_run::top_row;
use crate::screens::locking::LockingPage;
use crate::screens::shell::{ChatHandle, OffsetHandle};

pub mod notice;
pub mod reading;

#[cfg(test)]
mod tests;

/// The id of the root element.
pub const REMOVED_ROOT: &str = "removed";

/// A control of these screens. Each one is the submit button of a form without
/// a field. None sends, adds, links or changes anything.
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
}

impl RemovedControl {
    /// Every control but the rows and the ones under a message.
    pub const FIXED: [Self; 5] = [Self::Read, Self::Back, Self::Lock, Self::Older, Self::More];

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
            Self::MoreText(_) | Self::Chat(_) => None,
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
        }
    }
}

/// The way from a control to the root of these screens.
#[derive(Clone, Copy)]
pub(crate) struct Reader(Callback<RemovedControl>);

impl Reader {
    /// The press of `control`.
    pub(crate) fn press(self, control: RemovedControl) {
        self.0.call(control);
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
/// `tier` is the protection of this device, for the banner of a device
/// protected by its password alone. `unreadable` is set when the changes of
/// the own devices cannot be read, and says whether they are read again now.
/// `on_lock` runs with the first step of a lock, and `on_locked` once the
/// account is locked and the model holds nothing of it.
#[component]
pub fn RemovedScreen(
    tier: Option<Tier>,
    #[props(default)] unreadable: Option<bool>,
    #[props(default)] on_lock: Callback<()>,
    #[props(default)] on_locked: Callback<LockNote>,
) -> Element {
    let removed = use_signal(Removed::new);
    rsx! {
        RemovedView { removed, tier, unreadable, on_lock, on_locked }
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
) -> Element {
    let mut removed = removed;
    let backend = use_context::<ChatHandle>().0;
    let offsets = use_context::<OffsetHandle>().0;
    let press = use_callback(move |control: RemovedControl| {
        let mut apply = move |event| {
            let outcome = removed.write().apply(event);
            if outcome == Outcome::Moved(RemovedEffect::Lock) {
                on_lock.call(());
            }
            if outcome == Outcome::Moved(RemovedEffect::ReturnToUnlock) {
                on_locked.call(LockNote::default());
            }
            outcome
        };
        if let Outcome::Moved(effect) = apply(control.event()) {
            let chats = StoredChats::of(backend.clone());
            spawn(removed_driver::run(apply, chats, effect));
        }
    });
    use_context_provider(|| Reader(press));

    let state = removed.read().clone();
    if state.locking {
        return rsx! { LockingPage {} };
    }
    let banner = matches!(tier, Some(Tier::PasswordOnly)).then_some(PASSWORD_ONLY_BANNER);
    rsx! {
        div { id: REMOVED_ROOT, class: "shell",
            {top_row(banner)}
            match state.page {
                Page::Notice => rsx! { notice::RemovedNotice { unreadable } },
                Page::Reading => reading::reading_view(&state, offsets.as_ref()),
            }
        }
    }
}
