// SPDX-License-Identifier: AGPL-3.0-only
//! The line under an own message: where the message is, or where its send is,
//! "Try again", and "Delete message" for one that was not sent.
//!
//! - The words carry the whole meaning; the icon and the colour only repeat
//!   it. Nothing here announces itself: no line is a live region.
//! - The key of a message never reaches the page: the form of "Try again" is
//!   named by the place of the message.

use dioxus::prelude::*;

use super::Desk;
use super::composer::MessageBox;
use super::conversation::{PendingMark, UnsentDelete};
use super::handlers::{
    ShellControl, UnsentPress, delete_pending_form, delete_unsent_form, retry_form,
    retry_pending_form, retry_unsent_form,
};
use crate::components::button::{Button, ButtonKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::model::shell::strings::chat::{
    Loudness, UNSENT, delivery_words, lines_below, send_fault,
};
use crate::model::shell::{Beside, offers_again};
use crate::port::chat::{Delivery, HistoryPosition, Rest, RowKey};
use crate::text::common::words as common;
use crate::text::history::erase;
use crate::text::shell::chat as text;

/// The icon beside the words of `state`.
pub(super) const fn icon_of(state: Delivery, loudness: Loudness) -> IconName {
    match (loudness, state) {
        (Loudness::Warn | Loudness::Danger, _) => IconName::Alert,
        (Loudness::Quiet, Delivery::Sent) => IconName::Check,
        (Loudness::Quiet, state) if state.waits() => IconName::Clock,
        (Loudness::Quiet, _) => IconName::Info,
    }
}

/// The delivery line under an own message in `state`, whose waiting copies the
/// app sends again by itself when `app_retries`; `newest_paused` says that it is
/// the newest message of the chat that is paused, and `beside` what else the chat
/// says of its place. `retry` is the message and its place when "Try again" may
/// send it again; only one in a state of [`offers_again`] shows it. A device that
/// never `sends` shows no words about a second send. `message_box` is the one of
/// the chat, if it has one.
#[component]
pub fn DeliveryLine(
    state: Delivery,
    app_retries: bool,
    newest_paused: bool,
    beside: Beside,
    retry: Option<(HistoryPosition, RowKey)>,
    sends: bool,
    message_box: Option<MessageBox>,
) -> Element {
    let words = delivery_words(state, app_retries, newest_paused);
    let retry = retry.filter(|_| offers_again(state));
    let below = lines_below(state, words, beside, retry.is_some())
        .into_iter()
        .flatten()
        .filter(|_| sends || state != Delivery::Partly(Rest::Lost));
    let icon = icon_of(state, words.loudness);
    let class = match words.loudness {
        Loudness::Quiet => "delivery",
        Loudness::Warn => "delivery warn",
        Loudness::Danger => "delivery failed",
    };
    rsx! {
        div { class,
            Icon { name: icon, size: if words.loudness == Loudness::Quiet { IconSize::Px13 } else { IconSize::Px14 } }
            div { class: "delivery-words",
                p { class: "delivery-line", "{texts().plain(words.line)}" }
                for line in below {
                    p { class: "delivery-why", "{texts().plain(line)}" }
                }
            }
            if let Some((at, row)) = retry {
                RetryForm { id: retry_form(at), control: ShellControl::Retry(row), message_box }
            }
        }
    }
}

/// The line across the chat under the old messages nothing is known of.
#[component]
pub fn NotKnownAbove() -> Element {
    rsx! {
        div { class: "chat-day",
            p { class: "chat-day-label", "{texts().plain(text::NOT_KNOWN_ABOVE)}" }
        }
    }
}

/// The "Try again" form of an own message: its button presses `control` and
/// the page itself goes nowhere. `id` is the form id the tests and the page
/// script address it by. When the button leaves the page with the focus,
/// `message_box` takes it.
#[component]
fn RetryForm(id: String, control: ShellControl, message_box: Option<MessageBox>) -> Element {
    let desk = use_context::<Desk>();
    rsx! {
        form {
            id,
            class: "action-form",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                desk.press(control);
            },
            Button {
                kind: ButtonKind::Neutral,
                label: texts().plain(common::TRY_AGAIN),
                small: true,
                icon: IconName::Retry,
                focus_after: message_box.map(MessageBox::id),
            }
        }
    }
}

/// The "Delete message" form of an own message that was not sent, as
/// [`RetryForm`]. `failed` says that a deletion of it did not work.
#[component]
fn DeleteForm(id: String, row: RowKey, failed: bool, message_box: Option<MessageBox>) -> Element {
    let desk = use_context::<Desk>();
    rsx! {
        form {
            id,
            class: "action-form",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                desk.press(ShellControl::Unsent(UnsentPress::Delete(row)));
            },
            Button {
                kind: ButtonKind::Neutral,
                label: texts().plain(text::UNSENT_DELETE),
                small: true,
                focus_after: message_box.map(MessageBox::id),
            }
        }
        if failed {
            p { class: "delivery-why", "{texts().plain(erase::FAILED_TEXT)}" }
        }
    }
}

/// The line under an own message that is not stored in the history: "Sending…"
/// while its send runs; why it did not go, and "Try again" when `retry`, once it
/// failed and nothing went out; or that it was not sent, for one of an earlier
/// run. `delete` is the message when its text is on this device only: it can be
/// deleted. A device that never `sends` says that it was not sent, and offers
/// nothing. `message_box` is the one of the chat, if it has one.
#[component]
pub fn PendingLine(
    mark: PendingMark,
    retry: bool,
    #[props(default)] delete: Option<UnsentDelete>,
    #[props(default = true)] sends: bool,
    message_box: Option<MessageBox>,
) -> Element {
    match mark {
        PendingMark::Left(..) if !sends => rsx! {
            div { class: "delivery failed",
                Icon { name: IconName::Alert, size: IconSize::Px14 }
                div { class: "delivery-words",
                    p { class: "delivery-line", "{texts().plain(text::SEND_NOT_SENT_TITLE)}" }
                }
            }
        },
        PendingMark::Left(place, row) => rsx! {
            div { class: "delivery failed",
                NoticeBox { notice: UNSENT }
                if retry {
                    RetryForm { id: retry_unsent_form(place), control: ShellControl::Unsent(UnsentPress::Retry(row)), message_box }
                }
                if let Some(delete) = delete {
                    DeleteForm { id: delete_unsent_form(place), row: delete.row, failed: delete.failed, message_box }
                }
            }
        },
        PendingMark::Sending => rsx! {
            p { class: "delivery",
                Icon { name: IconName::Clock, size: IconSize::Px13 }
                "{texts().plain(text::SENDING)}"
            }
        },
        PendingMark::Failed(fault, ticket) => rsx! {
            div { class: "delivery failed",
                NoticeBox { notice: send_fault(fault) }
                if retry && fault.retryable() {
                    RetryForm {
                        id: retry_pending_form(ticket),
                        control: ShellControl::Unsent(UnsentPress::RetryPending(ticket)),
                        message_box,
                    }
                }
                if let Some(delete) = delete {
                    DeleteForm { id: delete_pending_form(ticket), row: delete.row, failed: delete.failed, message_box }
                }
            }
        },
    }
}
