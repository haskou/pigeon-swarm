// SPDX-License-Identifier: AGPL-3.0-only
//! Freeing space when the history is full: the notice over the composer, the
//! list of chats to delete from, and the confirmation of a deletion.
//!
//! - The notice says that nothing was sent and the text is still in the box,
//!   and gives the two ways out as buttons: delete the history of a chat, or
//!   choose how many messages to keep.
//! - Nothing is deleted before "Delete history", and the confirmation names
//!   the chat. The backdrop and the cross cancel.
//! - A failed deletion stays on the confirmation with its reason, and the same
//!   button tries again.

use dioxus::prelude::*;

use super::handlers::{ShellControl, erase_chat_form};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::history::{clear_fault, full_notice};
use crate::model::shell::{Erase, Full};
use crate::port::chat::ContactLine;
use crate::port::space::ClearFault;
use crate::screens::first_run::NoticeBox;
use crate::text::UserText;
use crate::text::history::{erase, full};

/// The notice of a full history of the kind `kind`, with its two buttons. The
/// first deletes the history of the open chat when `kind` is a full chat, and
/// opens the list of chats otherwise.
#[component]
pub fn FullNotice(kind: Full) -> Element {
    let words = texts();
    let notice = full_notice(kind);
    let (first, label) = if kind.deletes_this_chat() {
        (ShellControl::EraseThis, full::ACTION_DELETE_THIS)
    } else {
        (ShellControl::ErasePick, full::ACTION_DELETE_ANY)
    };
    rsx! {
        div { class: "note warn", role: "note",
            Icon { name: IconName::Alert, size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title", "{words.plain(notice.title)}" }
                p { class: "note-text", "{words.plain(notice.text)}" }
                div { class: "note-actions",
                    Opener {
                        kind: ButtonKind::Neutral,
                        label: words.plain(label),
                        form: first.form().unwrap_or_default(),
                        small: true,
                    }
                    Button {
                        kind: ButtonKind::Neutral,
                        label: words.plain(full::ACTION_KEEP),
                        form: ShellControl::KeepFewer.form(),
                        small: true,
                    }
                }
            }
        }
        Fixed { control: first }
        Fixed { control: ShellControl::KeepFewer }
    }
}

/// The dialog of the deletion in its state `erase`. `rows` are the chats of
/// the list.
#[component]
pub fn EraseModal(erase: Erase, rows: Vec<ContactLine>) -> Element {
    match erase {
        Erase::Choosing => rsx! {
            Choose { rows }
        },
        Erase::Asking { with, fault } => rsx! {
            Ask {
                row: rows.into_iter().find(|row| row.account == with),
                fault,
                busy: false,
            }
        },
        Erase::Deleting { with, .. } => rsx! {
            Ask {
                row: rows.into_iter().find(|row| row.account == with),
                fault: None,
                busy: true,
            }
        },
    }
}

/// The id of the dismiss form of both dialogs.
fn cancel_form() -> &'static str {
    ShellControl::EraseCancel.form().unwrap_or_default()
}

/// "Delete the history of which chat?": one row per chat.
#[component]
fn Choose(rows: Vec<ContactLine>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(erase::PICK_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel_form(),
            on_escape: move |()| desk.press(ShellControl::EraseCancel),
            actions: rsx! {
                ActionButton {
                    form: cancel_form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(erase::CANCEL),
                    autofocus: true,
                }
            },
            p { "{words.plain(erase::PICK_BODY)}" }
            div { class: "found-list",
                for (place, row) in rows.into_iter().enumerate() {
                    form {
                        key: "{place}",
                        id: erase_chat_form(place),
                        class: "action-form",
                        onsubmit: move |event: FormEvent| {
                            event.prevent_default();
                            desk.press(ShellControl::EraseChat(row.account));
                        },
                        button { r#type: "submit", class: "found-row",
                            Who { row: row.clone(), size: AvatarSize::Px40 }
                            Icon { name: IconName::Chevron, size: IconSize::Px17 }
                        }
                    }
                }
            }
        }
        Fixed { control: ShellControl::EraseCancel }
    }
}

/// The avatar and the name of a chat.
#[component]
fn Who(row: ContactLine, size: AvatarSize) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    rsx! {
        Avatar {
            initial: initial_of(&name),
            size,
            colour: UserColour::of(row.account.bytes()),
        }
        span { class: "found-words",
            span { class: "found-name",
                Untrusted { text: name }
            }
        }
    }
}

/// "Delete the history of this chat?", naming the chat; `fault` says why the
/// last try failed.
#[component]
fn Ask(row: Option<ContactLine>, fault: Option<ClearFault>, busy: bool) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(erase::TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel_form(),
            on_escape: move |()| desk.press(ShellControl::EraseCancel),
            actions: rsx! {
                ActionButton {
                    form: cancel_form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(erase::CANCEL),
                    autofocus: true,
                }
                ActionButton {
                    form: ShellControl::EraseConfirm.form().unwrap_or_default(),
                    kind: ButtonKind::Danger,
                    label: words.plain(erase::CONFIRM),
                    busy,
                }
            },
            p { "{words.plain(erase::BODY)}" }
            if let Some(row) = row {
                div { class: "erase-who",
                    Who { row, size: AvatarSize::Px40 }
                }
            }
            p { class: "erase-note", "{words.plain(erase::NOTE)}" }
            if let Some(fault) = fault {
                NoticeBox { notice: clear_fault(fault) }
            }
        }
        Fixed { control: ShellControl::EraseCancel }
        Fixed { control: ShellControl::EraseConfirm }
    }
}
