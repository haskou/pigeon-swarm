// SPDX-License-Identifier: AGPL-3.0-only
//! The composer under the messages of a conversation, or what stands there
//! while the chat takes no message, and where the focus goes.
//!
//! - The form is drawn anew only when the model bumps its generation or the
//!   contact changes, so a message that arrives never wipes half-typed text and
//!   text typed for one contact is never in the field of another. Its submit
//!   names the contact it was drawn for. It takes the next message while a send
//!   runs.
//! - When a control that had the focus leaves the page, the focus goes to the
//!   [`MessageBox`] of its chat: to the field while it is empty, to the element
//!   around the form while the field holds a text or can hold one, and to what
//!   stands there while there is no form. So the next key replaces no text and
//!   sends nothing.

use dioxus::prelude::*;

use super::conversation::CHAT_NAME_ID;
use super::handlers::{FieldForm, ShellControl};
use super::history::FullNotice;
use super::requests::DoneLine;
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::end_mark::EmptyMark;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::model::shell::strings::chat::{HELD_NOTE, store_fault};
use crate::model::shell::strings::trust::{HOLD_BAR, KEYS_CHANGED_CANNOT_WAIT, keys_changed};
use crate::model::shell::{Composer, ComposerPhase, Conversation, Gate};
use crate::port::chat::{AccountKey, ContactLine, MessageText, Trust};
use crate::text::arguments::Counted;
use crate::text::history::erase;
use crate::text::shell::chat as text;
use crate::text::shell::name as name_text;

/// What takes the keyboard of one opening of a chat when a control that had the
/// focus leaves the page: its message box, or what stands in its place. An id
/// holds the number of the opening and never the contact, so what leaves one chat
/// names nothing in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageBox(u64);

impl MessageBox {
    /// The one of `chat`.
    #[must_use]
    pub const fn of(chat: &Conversation) -> Self {
        Self(chat.opening())
    }

    /// The id of the element.
    #[must_use]
    pub fn id(self) -> String {
        format!("message-box-{}", self.0)
    }
}

/// The element that has the id of a [`MessageBox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeysGoTo {
    /// The message field: it is empty, so a key replaces nothing and Enter sends
    /// nothing.
    Field,
    /// The element around the form, where Enter does nothing: the field holds a
    /// text, or can hold one.
    AroundTheForm,
    /// What stands there while there is no form.
    InItsPlace,
}

impl KeysGoTo {
    /// The one of `chat` with `composer`, which takes a message as `gate` says.
    fn of(chat: &Conversation, composer: &Composer, gate: Gate) -> Self {
        match gate {
            Gate::Paused | Gate::Off => Self::InItsPlace,
            Gate::Open
                if composer.refill.is_none()
                    && chat.field().is_filled(composer.form) != Some(true) =>
            {
                Self::Field
            }
            Gate::Open => Self::AroundTheForm,
        }
    }
}

/// The part under the messages: the composer, or why there is none. `shared` says
/// that another contact has a name like this one: a contact that is not verified
/// has a line about it over the composer. `cannot_wait` says that a message of the
/// chat says that a new one cannot wait here.
#[component]
pub(super) fn ComposerArea(
    chat: Conversation,
    composer: Composer,
    row: ContactLine,
    gate: Gate,
    awaiting: bool,
    shared: bool,
    emptied: bool,
    cannot_wait: bool,
) -> Element {
    // After a press on the button over the end of the chat, and on the last "Got
    // it" of a chat, the focus goes to the message box, or to what stands in its
    // place.
    let focus = chat.takes_focus() || chat.contact_devices().focuses_the_message_box();
    let message_box = MessageBox::of(&chat);
    let keys = KeysGoTo::of(&chat, &composer, gate);
    match gate {
        Gate::Paused => rsx! {
            div { class: "composer-area",
                div { class: "hold-bar", role: "note",
                    Icon { name: IconName::Alert, size: IconSize::Px22 }
                    div {
                        class: "hold-words",
                        id: message_box.id(),
                        tabindex: "-1",
                        autofocus: focus,
                        p { class: "hold-title", "{texts().plain(HOLD_BAR.title)}" }
                        p { class: "hold-text", "{texts().plain(HOLD_BAR.text)}" }
                    }
                    Button {
                        kind: ButtonKind::Primary,
                        label: texts().plain(text::COMPARE_NUMBER),
                        form: ShellControl::Compare.form(),
                        small: true,
                    }
                }
                Fixed { control: ShellControl::Compare }
            }
        },
        Gate::Off => rsx! {
            div { class: "composer-area",
                ComposerOff { message_box, focus }
            }
        },
        Gate::Open => rsx! {
            div { class: "composer-area",
                if shared && row.trust != Trust::Verified {
                    NoteLine { kind: NoteKind::Warn, text: texts().plain(name_text::CHAT_LINE) }
                }
                if awaiting {
                    NoticeBox { notice: HELD_NOTE }
                }
                if chat.keys_marked(row.trust) {
                    if cannot_wait {
                        NoticeBox { notice: KEYS_CHANGED_CANNOT_WAIT }
                    } else if let Some(notice) = keys_changed(Trust::KeysChangedNotVerified) {
                        NoticeBox { notice }
                    }
                    // A box of its own keeps the button at its size, at the left.
                    div {
                        Button {
                            kind: ButtonKind::Neutral,
                            label: texts().plain(text::COMPARE_NUMBER),
                            form: ShellControl::Compare.form(),
                            small: true,
                        }
                        Fixed { control: ShellControl::Compare }
                    }
                }
                match composer.phase {
                    ComposerPhase::TooLong(excess) => {
                        let words = texts();
                        let excess = Counted { count: excess.characters() };
                        rsx! {
                            Note {
                                kind: NoteKind::Warn,
                                title: words.plain(text::SEND_TOO_LONG_TITLE),
                                text: words.words(text::SEND_TOO_LONG_BY, &excess),
                            }
                        }
                    }
                    ComposerPhase::Full(kind) => rsx! {
                        FullNotice { kind, deletable: true }
                    },
                    ComposerPhase::NotStored(fault) => rsx! {
                        NoticeBox { notice: store_fault(fault) }
                    },
                    ComposerPhase::Ready | ComposerPhase::Storing(_) => rsx! {},
                }
                if emptied {
                    DoneLine { line: texts().plain(erase::DELETED) }
                }
                ComposerForm { with: chat.with(), composer, message_box, keys, focus }
            }
        },
    }
}

/// A composer that takes nothing: no form, no listener, and the Send mark
/// drawn off, as a picture with no control in it. `focus` gives it the focus.
#[component]
fn ComposerOff(message_box: MessageBox, focus: bool) -> Element {
    let off = texts().plain(text::COMPOSER_OFF);
    rsx! {
        div {
            class: "composer off",
            id: message_box.id(),
            role: "group",
            "aria-label": off.clone(),
            tabindex: "-1",
            autofocus: focus,
            input {
                class: "composer-input",
                r#type: "text",
                disabled: true,
                placeholder: off.clone(),
                "aria-label": off,
            }
            span { class: "send-button", "aria-hidden": "true",
                Icon { name: IconName::Send, size: IconSize::Px17 }
            }
        }
    }
}

/// The key of the composer form of the contact `with` at `generation`. It
/// holds both, so the form of another contact is a new element even when its
/// generation is the same: text typed in one field is never in the field of
/// another contact. The key never reaches the page.
fn form_key(with: AccountKey, generation: u32) -> String {
    format!("{:?}-{generation}", with.bytes())
}

/// The element id of the mark that says whether the message field is empty.
pub(super) const EMPTY_MARK: &str = "message-empty";

/// The composer of the conversation with `with`: one text field and Send, a
/// round button with the send icon. The form is keyed on the contact and its
/// generation, so a new one replaces it only when the contact changes or the
/// model says so, and its submit names the contact it was drawn for. It takes
/// the next message while a send runs, and holds the text, read only, while it is
/// being stored. Its field is described by the name in the
/// head of the chat. `keys` says which element has the id of `message_box`. The
/// form and what is in it name it, so a new form takes the keyboard from the one it
/// replaces. `focus` gives the focus to the field, and to the element around the
/// form while a text was put into it: an engine selects a text whole when its field
/// takes the focus, and the next key would replace it. The mark after the field
/// says when it stops being empty and when it is empty again, and never what is
/// typed.
#[component]
fn ComposerForm(
    with: AccountKey,
    composer: Composer,
    message_box: MessageBox,
    keys: KeysGoTo,
    focus: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let placeholder = words.plain(text::PLACEHOLDER);
    let form = FieldForm::Message(with);
    let generation = composer.form;
    let id = |of| (keys == of).then(|| message_box.id());
    let put_in = composer.refill.is_some();
    rsx! {
        for key in std::iter::once(form_key(with, generation)) {
            div {
                key: "{key}",
                id: id(KeysGoTo::AroundTheForm),
                class: "composer-box",
                tabindex: "-1",
                autofocus: focus && put_in,
                "data-focus-after": message_box.id(),
                form {
                    id: form.form(),
                    class: "composer",
                    onsubmit: move |event: FormEvent| desk.submit(form, &event),
                    input {
                        id: id(KeysGoTo::Field),
                        class: "composer-input",
                        r#type: "text",
                        name: form.field(),
                        placeholder: placeholder.clone(),
                        "aria-label": placeholder.clone(),
                        "aria-describedby": CHAT_NAME_ID,
                        initial_value: composer.refill.as_ref().map(MessageText::as_text),
                        readonly: matches!(composer.phase, ComposerPhase::Storing(_)),
                        autocomplete: "off",
                        required: true,
                        autofocus: focus && !put_in,
                        "data-focus-after": message_box.id(),
                    }
                    EmptyMark {
                        id: EMPTY_MARK,
                        onempty: move |empty| desk.field_seen(with, generation, empty),
                    }
                    button {
                        r#type: "submit",
                        class: "send-button",
                        "aria-label": words.plain(text::SEND),
                        "data-focus-after": message_box.id(),
                        Icon { name: IconName::Send, size: IconSize::Px17 }
                    }
                }
            }
        }
    }
}
