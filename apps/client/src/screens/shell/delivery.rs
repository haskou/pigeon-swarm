// SPDX-License-Identifier: AGPL-3.0-only
//! The line under an own message: where the message is, or where its send is,
//! and "Try again".
//!
//! - The words carry the whole meaning; the icon and the colour only repeat
//!   it. Nothing here announces itself: no line is a live region.
//! - The key of a message never reaches the page: the form of "Try again" is
//!   named by the place of the message.

use dioxus::prelude::*;

use super::Desk;
use super::conversation::PendingMark;
use super::handlers::{ShellControl, retry_form, retry_pending_form};
use super::parts::LineView;
use crate::components::button::{Button, ButtonKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::shell::strings::chat::{DELIVERED, Loudness, delivery_words, send_fault};
use crate::port::chat::{Delivery, HistoryPosition, Rest, RowKey};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::UserText;
use crate::text::common::words as common;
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
/// app sends again by itself when `app_retries`. `retry` is the message and its
/// place when "Try again" may send it again; only a message that no device is
/// known to have shows it. A device that never `sends` shows no words about a
/// second send.
#[component]
pub fn DeliveryLine(
    state: Delivery,
    app_retries: bool,
    name: UserText,
    retry: Option<(HistoryPosition, RowKey)>,
    sends: bool,
) -> Element {
    let words = delivery_words(state, app_retries);
    let more = words
        .more
        .filter(|_| sends || state != Delivery::Partly(Rest::Lost));
    let icon = icon_of(state, words.loudness);
    let class = match words.loudness {
        Loudness::Quiet => "delivery",
        Loudness::Warn => "delivery warn",
        Loudness::Danger => "delivery failed",
    };
    let retry = retry.filter(|_| matches!(state, Delivery::NotDelivered(_)));
    rsx! {
        div { class,
            Icon { name: icon, size: if words.loudness == Loudness::Quiet { IconSize::Px13 } else { IconSize::Px14 } }
            div { class: "delivery-words",
                p { class: "delivery-line",
                    LineView { line: words.line, name: name.clone() }
                }
                if let Some(line) = more {
                    p { class: "delivery-why",
                        LineView { line, name }
                    }
                }
            }
            if state == Delivery::Sent {
                // Not built yet: "Delivered", a receipt from the contact.
                Unbuilt { part: DELIVERED }
            }
            if let Some((at, row)) = retry {
                RetryForm { id: retry_form(at), control: ShellControl::Retry(row) }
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
/// script address it by.
#[component]
fn RetryForm(id: String, control: ShellControl) -> Element {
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
            }
        }
    }
}

/// The line under an own message whose send did not answer yet: "Sending…"
/// while it runs; why it did not go, and "Try again" when `retry`, once it
/// failed and nothing went out.
#[component]
pub fn PendingLine(mark: PendingMark, retry: bool) -> Element {
    match mark {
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
                        control: ShellControl::RetryPending(ticket),
                    }
                }
            }
        },
    }
}
