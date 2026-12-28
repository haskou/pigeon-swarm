// SPDX-License-Identifier: AGPL-3.0-only
//! Freeing space when the history is full: the notices over the composer, the
//! list of chats to delete from, and the confirmation of a deletion.
//!
//! - The notice says that nothing was sent and the text is still in the box,
//!   and gives the two ways out as buttons: delete the history of a chat, or
//!   choose how many messages to keep. The notice of a received message that
//!   found no room gives the same two.
//! - Nothing is deleted before "Delete history", and the confirmation says whose
//!   chat it is in a box of its own, with the account number. The backdrop and
//!   the cross cancel.
//! - A failed deletion stays on the confirmation with its reason, and the same
//!   button tries again. While it runs, the confirmation says so in words.

use dioxus::prelude::*;

use super::handlers::{ShellControl, erase_chat_form};
use super::parts::{
    ContactWho, LockWhile, NameLines, NameNoteBox, WHO_ID, beside_number, late_name,
};
use super::side::sign_of;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::doing::{Doing, Work};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::components::user_colour::UserColour;
use crate::model::first_run::strings::Notice;
use crate::model::shell::strings::history::{clear_fault, full_notice, received_notice};
use crate::model::shell::{Erase, Full, NoteSays, Subject};
use crate::port::chat::{ContactLine, Trust};
use crate::port::space::ClearFault;
use crate::text::UserText;
use crate::text::history::{erase, full};

/// The notice of a full history of the kind `kind`, with its two buttons. The
/// first deletes the history of the open chat when `kind` is a full chat, and
/// opens the list of chats otherwise: without a chat, `deletable` is false and
/// the button is not there.
#[component]
pub fn FullNotice(kind: Full, deletable: bool) -> Element {
    rsx! {
        WaysOut { kind, notice: full_notice(kind), deletable }
    }
}

/// The notice of a received message that found no room in the history of the
/// kind `kind`, with the two buttons of [`FullNotice`]. It holds no part of the
/// message, and it is no live region.
#[component]
pub fn UnsavedNotice(kind: Full) -> Element {
    rsx! {
        WaysOut { kind, notice: received_notice(kind), deletable: true }
    }
}

/// `notice` with the two ways to free space in a history of the kind `kind`; the
/// first is there only when `deletable`.
#[component]
fn WaysOut(kind: Full, notice: Notice, deletable: bool) -> Element {
    let words = texts();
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
                    if deletable {
                        Opener {
                            kind: ButtonKind::Neutral,
                            label: words.plain(label),
                            form: first.form().unwrap_or_default(),
                            small: true,
                        }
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
        if deletable {
            Fixed { control: first }
        }
        Fixed { control: ShellControl::KeepFewer }
    }
}

/// The dialog of the deletion in its state `erase`. `rows` are the chats of
/// the list, and `says` is the note on the name.
#[component]
pub fn EraseModal(erase: Erase, rows: Vec<ContactLine>, says: NoteSays) -> Element {
    let (with, fault, busy) = match erase {
        Erase::Choosing => {
            return rsx! {
                Choose { rows }
            };
        }
        Erase::Asking { with, fault } => (with, fault, false),
        Erase::Deleting { with, .. } => (with, None, true),
    };
    let row = rows.into_iter().find(|row| row.account == with.account);
    rsx! {
        Ask { with, trust: row.map(|row| row.trust), says, fault, busy }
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
            scrolls: true,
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
                            ChatName { row: row.clone() }
                            Icon { name: IconName::Chevron, size: IconSize::Px17 }
                        }
                    }
                }
            }
        }
        Fixed { control: ShellControl::EraseCancel }
    }
}

/// The avatar, the name and the account number of a chat of the list.
#[component]
fn ChatName(row: ContactLine) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    rsx! {
        Avatar {
            initial: initial_of(&name),
            size: AvatarSize::Px40,
            colour: UserColour::of(row.account.bytes()),
        }
        NameLines { name: beside_number(&row.name), number: row.number.clone(), sign: sign_of(&row) }
    }
}

/// "Delete the history of this chat?", about the chat `with`, as it was shown
/// when the question opened; `trust` is the trust in its keys now, and `fault`
/// says why the last try failed.
#[component]
fn Ask(
    with: Subject,
    trust: Option<Trust>,
    says: NoteSays,
    fault: Option<ClearFault>,
    busy: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(erase::TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel_form(),
            on_escape: move |()| desk.press(ShellControl::EraseCancel),
            step: u8::from(busy),
            about: WHO_ID,
            scrolls: true,
            actions: rsx! {
                LockWhile { waiting: busy }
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
            p { class: "erase-note", "{words.plain(erase::NOTE)}" }
            ContactWho { subject: with, trust }
            NameNoteBox { says }
            if let Some(fault) = fault {
                // Low in the body, so the box that scrolls shows it.
                div { class: "asked-again",
                    NoticeBox { notice: clear_fault(fault) }
                }
            }
            Doing {
                now: if busy {
                    Some(Work::DeletingHistory)
                } else {
                    late_name(says, fault.is_some())
                },
            }
        }
        Fixed { control: ShellControl::EraseCancel }
        Fixed { control: ShellControl::EraseConfirm }
    }
}
