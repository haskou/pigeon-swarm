// SPDX-License-Identifier: AGPL-3.0-only
//! The page of the own username, over the Account page: the full username that
//! is held, the form that changes the name and who can find the person by it,
//! and the dialogs of a change.
//!
//! The full username is the text of the account library, drawn as it came. A
//! click on it selects all of it, as on the own contact card, and a screen
//! reader hears it character by character. The page says that the username is
//! published only through the chip of what is held, and the chip waits while the
//! node has not confirmed it.

use dioxus::prelude::*;

use super::handlers::{FINDABLE, FieldForm, ShellControl, findable_value};
use super::nodes::chip_kind;
use super::parts::PersonNote;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::Chip;
use crate::components::dialog::{Backdrop, Dialog, use_return};
use crate::components::field::{Field, FieldState};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind};
use crate::components::radio::RadioCard;
use crate::components::texts::texts;
use crate::components::untrusted::{Sentence, Untrusted};
use crate::model::shell::strings::username::{
    NameChip, Placed, choice_text, choice_title, fault, held_chip, read_fault, standing_note,
    stopped,
};
use crate::model::shell::username::{Change, Ended, NameForm, Stopped};
use crate::model::shell::{NameEdit, NameRead, UsernamePage, WayOn};
use crate::port::chat::Findable;
use crate::port::username::{FullNameText, OwnName};
use crate::screens::first_run::NoticeBox;
use crate::screens::first_run::ready::spoken;
use crate::text::common::{controls, words as common};
use crate::text::first_run::names as first;
use crate::text::profile::page as profile_key;
use crate::text::shell::account as account_key;
use crate::text::spoken::SpokenWords;
use crate::text::username::{ends, page as key, questions, refused, rules, spoken as marks};
use crate::text::{Key, Message, Named, Texts, UserText};

/// The id of the title of the choices.
const CHOICES_TITLE: &str = "shell-username-find";

/// The choices while nothing is published: none is picked, so that nothing is
/// published by default.
const FIRST_CHOICES: &[Findable] = &[Findable::FullUsernameOnly, Findable::ByName];

/// The choices while a username is published.
const ALL_CHOICES: &[Findable] = &[
    Findable::NotPublished,
    Findable::FullUsernameOnly,
    Findable::ByName,
];

/// The full username `text` for a screen reader: each character with the words
/// of `words`, a word for each mark, and a pause at each group of the second
/// part.
fn spoken_name(text: &str, texts: &Texts, words: &SpokenWords) -> String {
    let texts = texts.in_language(words.language());
    let mut groups = String::new();
    for character in text.chars() {
        match character {
            '-' => groups.push(' '),
            '#' => groups.push_str(" # "),
            other => groups.push(other),
        }
    }
    // The marks have no word in the table of the account number: each is one
    // spelled character, so it is found again whole.
    spoken(&groups, words)
        .split("; ")
        .map(|group| {
            group
                .split(", ")
                .map(|character| match character {
                    "#" => texts.plain(marks::SPOKEN_HASH).to_string(),
                    "." => texts.plain(marks::SPOKEN_DOT).to_string(),
                    "_" => texts.plain(marks::SPOKEN_UNDERSCORE).to_string(),
                    other => other.to_owned(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The full username in the box of a code. One tab stop; a click selects all of
/// it.
#[component]
pub fn FullUsername(full: FullNameText) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let said = spoken_name(full.text(), &words, &spoken_words);
    rsx! {
        div { class: "code-box",
            span { class: "code-label", "{words.plain(key::FULL_LABEL)}" }
            div {
                class: "code-value whole",
                tabindex: "0",
                lang: spoken_words.language().tag(),
                "aria-label": said,
                span { "aria-hidden": "true",
                    Untrusted { text: UserText::new(full.text().to_owned()) }
                }
            }
        }
    }
}

/// The chip of the own username.
#[component]
pub fn UsernameChip(chip: NameChip) -> Element {
    rsx! {
        Chip {
            kind: chip_kind(chip.tone),
            label: texts().plain(chip.words),
            icon: chip.waiting.then_some(IconName::Clock),
        }
    }
}

/// The username that is held: the full one, or the name alone while it is not
/// published.
#[component]
pub fn HeldName(held: OwnName) -> Element {
    match held.full {
        Some(full) => rsx! {
            FullUsername { full }
        },
        None => rsx! {
            span { class: "account-name", Untrusted { text: UserText::new(held.name) } }
        },
    }
}

/// The page, under its title.
#[component]
pub fn UsernameView(page: UsernamePage) -> Element {
    let words = texts();
    match &page.read {
        NameRead::Idle | NameRead::Loading => rsx! {
            p { class: "settings-card-text", "{words.plain(key::LOADING)}" }
        },
        NameRead::Failed(why) => rsx! {
            NoticeBox { notice: read_fault(*why) }
            div { class: "actions",
                ActionButton {
                    form: ShellControl::UsernameRetry.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(common::TRY_AGAIN),
                }
            }
            Fixed { control: ShellControl::UsernameRetry }
        },
        NameRead::Loaded(held) => rsx! {
            p { class: "settings-card-text", "{words.plain(key::INTRO)}" }
            News { page: page.clone() }
            HeldCard { held: held.clone(), state_known: page.state_known() }
            NameFormView { page: page.clone(), held: held.clone() }
        },
    }
}

/// What the page says over the form: that the change is sent, why the last one
/// did not finish, and what the node has not confirmed.
#[component]
fn News(page: UsernamePage) -> Element {
    let words = texts();
    if matches!(page.edit, NameEdit::Sending { .. }) {
        return rsx! {
            Note {
                kind: NoteKind::Info,
                title: words.plain(ends::SENDING_TITLE),
                text: words.plain(ends::SENDING_TEXT),
            }
        };
    }
    let waits = page
        .held()
        .filter(|_| page.state_known())
        .and_then(|held| standing_note(held.standing));
    rsx! {
        match page.problem().map(fault) {
            Some(Placed::Note(notice)) => rsx! {
                NoticeBox { notice }
            },
            Some(Placed::TooSoon(hours)) => rsx! {
                Note {
                    kind: NoteKind::Warn,
                    title: words.plain(rules::TOO_SOON_TITLE),
                    text: words.words(rules::TOO_SOON_TEXT, &hours),
                }
            },
            // Under the field, or in the dialog.
            Some(Placed::Help(_) | Placed::Dialog(_)) | None => rsx! {},
        }
        if let Some(notice) = waits {
            NoticeBox { notice }
        }
    }
}

/// The card of the username that is held. The chip is not drawn while the state
/// is not known.
#[component]
fn HeldCard(held: Option<OwnName>, state_known: bool) -> Element {
    let words = texts();
    let chip = state_known.then(|| held_chip(held.as_ref()));
    let whole = held.as_ref().is_some_and(|held| held.full.is_some());
    rsx! {
        section { class: "settings-card",
            if !whole {
                h2 { class: "settings-card-title", "{words.plain(account_key::HANDLE_LABEL)}" }
            }
            if let Some(held) = held {
                HeldName { held }
            }
            if let Some(chip) = chip {
                div { class: "account-handle", UsernameChip { chip } }
            }
            if whole {
                p { class: "settings-card-text", "{words.plain(key::FULL_TEXT)}" }
            }
        }
    }
}

/// The form: the name, who can find the person by it, and Cancel and the button
/// that publishes. The webview holds the submit back until a choice is made.
#[component]
fn NameFormView(page: UsernamePage, held: Option<OwnName>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let id = FieldForm::Username.form();
    let back = use_return(Some(id));
    let sent = match &page.edit {
        NameEdit::Typing { form, .. } => form.clone(),
        NameEdit::Asking { form, .. }
        | NameEdit::Sending { form, .. }
        | NameEdit::Refused { form, .. } => Some(form.clone()),
        NameEdit::Ended(_) => None,
    };
    let busy = matches!(page.edit, NameEdit::Sending { .. });
    let published = held.as_ref().filter(|held| held.is_published());
    let (choices, submit) = if published.is_some() {
        (ALL_CHOICES, key::SAVE)
    } else {
        (FIRST_CHOICES, key::PUBLISH)
    };
    let picked = sent
        .as_ref()
        .map(|form| form.findable)
        .or_else(|| published.map(|held| held.findable));
    let typed = sent.as_ref().map_or_else(
        || held.as_ref().map(|held| held.name.clone()),
        |form| Some(form.typed.text().to_owned()),
    );
    let (help, state) = match page.problem().map(fault) {
        _ if busy => (first::USERNAME_HELP, FieldState::Disabled),
        Some(Placed::Help(help)) => (help, FieldState::Error),
        Some(Placed::Note(_) | Placed::TooSoon(_) | Placed::Dialog(_)) | None => {
            (first::USERNAME_HELP, FieldState::Ready)
        }
    };
    let drawn = drawing_key(sent.as_ref(), published.is_some(), back.key);
    rsx! {
        // Drawn anew after a submit and after a dialog, so it shows what the
        // person sent, or what is held.
        for drawn in std::iter::once(drawn) {
            form {
                key: "{drawn}",
                id,
                class: "stack gated",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Username, &event),
                Field {
                    name: FieldForm::Username.field(),
                    label: words.plain(account_key::HANDLE_LABEL),
                    placeholder: words.plain(account_key::HANDLE_LABEL),
                    help: words.plain(help),
                    value: typed.clone().map(UserText::new),
                    state,
                    required: true,
                }
                div { class: "find", role: "radiogroup", "aria-labelledby": CHOICES_TITLE,
                    p { class: "find-title", id: CHOICES_TITLE, "{words.plain(first::FIND_TITLE)}" }
                    for choice in choices.iter().copied() {
                        RadioCard {
                            name: FINDABLE,
                            value: findable_value(choice),
                            title: words.plain(choice_title(choice)),
                            text: words.plain(choice_text(choice)),
                            chosen: picked == Some(choice),
                            required: true,
                            disabled: busy,
                        }
                    }
                }
                p { class: "find-text", "{words.plain(key::RULE)}" }
                div { class: "actions",
                    ActionButton {
                        form: ShellControl::UsernameCancel.form().unwrap_or_default(),
                        kind: ButtonKind::Ghost,
                        label: words.plain(profile_key::CANCEL),
                    }
                    Button {
                        kind: ButtonKind::Primary,
                        label: words.plain(submit),
                        busy,
                        autofocus: back.autofocus,
                    }
                }
            }
        }
        Fixed { control: ShellControl::UsernameCancel }
    }
}

/// The key of the form: it changes when the form has to show other values than
/// the ones it was drawn with, and never while the person types.
fn drawing_key(sent: Option<&NameForm>, published: bool, dialogs: u32) -> String {
    let sent = sent.map_or_else(String::new, |form| {
        format!("{}-{}", findable_value(form.findable), form.typed.text())
    });
    format!("{dialogs}-{published}-{sent}")
}

/// A message with the place of a name, as the title of a dialog or the words of
/// a button: the name is in one isolate.
fn with_name(words: &Texts, message: Key<Named>, name: &str) -> Message {
    words.attribute(message, &Named, &[UserText::new(name.to_owned())])
}

/// The dialog over the page, if one is open.
#[component]
pub fn UsernameDialog(page: UsernamePage) -> Element {
    if !page.dialog_open() {
        return rsx! {};
    }
    let held = page.held().map(|held| held.name.clone());
    rsx! {
        match page.edit {
            NameEdit::Asking { form, change, held } => rsx! {
                QuestionDialog { typed: form.typed.text().to_owned(), change, held }
            },
            NameEdit::Ended(ended) => rsx! {
                EndedDialog { ended, name: held.unwrap_or_default() }
            },
            NameEdit::Refused { named, why, .. } => rsx! {
                RefusedDialog { named, why }
            },
            NameEdit::Typing { .. } | NameEdit::Sending { .. } => rsx! {},
        }
        Fixed { control: ShellControl::UsernameDismiss }
    }
}

/// The question before the published name `held` is taken away: "Stop
/// publishing" or "Change username" to `typed`. The safe answer has the focus.
#[component]
fn QuestionDialog(typed: String, change: Change, held: String) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let dismiss = ShellControl::UsernameDismiss.form().unwrap_or_default();
    let renames = change == Change::Rename;
    let (title, note, keep, confirm, kind) = if renames {
        (
            with_name(&words, questions::RENAME_TITLE, &typed),
            questions::RENAME_NOTE,
            profile_key::CANCEL,
            questions::RENAME_CONFIRM,
            ButtonKind::Neutral,
        )
    } else {
        (
            with_name(&words, questions::WITHDRAW_TITLE, &held),
            questions::WITHDRAW_NOTE,
            questions::WITHDRAW_KEEP,
            questions::WITHDRAW_CONFIRM,
            ButtonKind::Danger,
        )
    };
    rsx! {
        Dialog {
            title,
            backdrop: Backdrop::SeeThrough,
            dismiss,
            on_escape: move |()| desk.press(ShellControl::UsernameDismiss),
            actions: rsx! {
                ActionButton {
                    form: dismiss,
                    kind: ButtonKind::Primary,
                    label: words.plain(keep),
                    autofocus: true,
                }
                ActionButton {
                    form: ShellControl::UsernameConfirm.form().unwrap_or_default(),
                    kind,
                    label: words.plain(confirm),
                }
            },
            p {
                if renames {
                    Sentence {
                        parts: words.sentence(questions::RENAME_TEXT, &Named, &[UserText::new(held)]),
                    }
                } else {
                    "{words.plain(questions::WITHDRAW_TEXT)}"
                }
            }
            p { class: "erase-note", "{words.plain(note)}" }
        }
        Fixed { control: ShellControl::UsernameConfirm }
    }
}

/// The end of a change that the node confirmed. `name` is the username that is
/// held now.
#[component]
fn EndedDialog(ended: Ended, name: String) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let dismiss = ShellControl::UsernameDismiss.form().unwrap_or_default();
    let title = match ended {
        Ended::Published(_) => words.plain(ends::PUBLISHED_TITLE),
        Ended::Renamed => with_name(&words, ends::RENAMED_TITLE, &name),
        Ended::Withdrawn => words.plain(ends::WITHDRAWN_TITLE),
    };
    let by_name = ended == Ended::Published(Findable::ByName);
    let said = match ended {
        Ended::Published(_) => ends::PUBLISHED_FULL_TEXT,
        Ended::Renamed => ends::RENAMED_TEXT,
        Ended::Withdrawn => first::RADIO_NOT_PUBLISHED_TEXT,
    };
    rsx! {
        Dialog {
            title,
            backdrop: Backdrop::SeeThrough,
            dismiss,
            on_escape: move |()| desk.press(ShellControl::UsernameDismiss),
            actions: rsx! {
                ActionButton {
                    form: dismiss,
                    kind: ButtonKind::Primary,
                    label: words.plain(first::DONE),
                    autofocus: true,
                }
            },
            div { class: "done-mark",
                Icon { name: IconName::Check, size: IconSize::Px24 }
            }
            p {
                if by_name {
                    Sentence {
                        parts: words.sentence(
                            ends::PUBLISHED_BY_NAME_TEXT,
                            &Named,
                            &[UserText::new(name)],
                        ),
                    }
                } else {
                    "{words.plain(said)}"
                }
            }
            if ended != Ended::Withdrawn {
                p { "{words.plain(ends::KEEP_TEXT)}" }
            }
        }
    }
}

/// The answer of a node that did not take all of a change, and the ways on.
/// `named` is the name it answered about.
#[component]
fn RefusedDialog(named: String, why: Stopped) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let dismiss = ShellControl::UsernameDismiss.form().unwrap_or_default();
    let shown = match &why {
        Stopped::Node(_) | Stopped::NotTakenBack => named,
        Stopped::Halfway { old, .. } => old.typed.text().to_owned(),
    };
    // Another name is the way on when the node has no room for this one, and
    // when it did not take the new one.
    let another = why.offers(WayOn::OtherName);
    rsx! {
        Dialog {
            title: words.plain(refused::REFUSED_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss,
            on_escape: move |()| desk.press(ShellControl::UsernameDismiss),
            focus_close: another,
            actions: rsx! {
                if !another {
                    ActionButton {
                        form: dismiss,
                        kind: ButtonKind::Neutral,
                        label: words.plain(controls::CLOSE),
                        autofocus: true,
                    }
                }
                if why.offers(WayOn::Again) {
                    ActionButton {
                        form: ShellControl::UsernameAgain.form().unwrap_or_default(),
                        kind: ButtonKind::Primary,
                        label: words.plain(common::TRY_AGAIN),
                    }
                }
                if why.offers(WayOn::FullOnly) {
                    ActionButton {
                        form: ShellControl::UsernameFullOnly.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(first::RADIO_FULL_USERNAME_TITLE),
                    }
                }
                if why.offers(WayOn::TakeBack) {
                    ActionButton {
                        form: ShellControl::UsernameTakeBack.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: with_name(&words, refused::TAKE_BACK, &shown),
                    }
                }
                if another {
                    ActionButton {
                        form: ShellControl::UsernameOther.form().unwrap_or_default(),
                        kind: ButtonKind::Primary,
                        label: words.plain(refused::CHOOSE_ANOTHER),
                    }
                }
            },
            PersonNote { notice: stopped(&why), name: UserText::new(shown.clone()) }
        }
        Fixed { control: ShellControl::UsernameAgain }
        Fixed { control: ShellControl::UsernameFullOnly }
        Fixed { control: ShellControl::UsernameTakeBack }
        Fixed { control: ShellControl::UsernameOther }
    }
}
