// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password: its form, what became of it, the notice of one
//! that is not confirmed, and the page for an account that may be compromised.
//!
//! The three secret fields are in one form. A change that starts replaces it, so
//! they are empty at every answer; a new password that is refused before
//! anything is sent stays in them, masked again. Every other button is in an
//! empty form of its own; the one of the compromised account stands outside the
//! form, so it sends no password. The field to correct, or the first one under a
//! notice, takes the focus, and what the page says is its description. No page
//! here has a status region: the one of the window says that a change is not
//! confirmed while its page is not open.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::security::Title;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateText};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind, NoteLine, NoticeBox};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::strings::protect::character;
use crate::model::shell::strings::password::{CLOSED, Said, UNSURE, again, not_done};
use crate::model::shell::{ChangeState, NotDone, PasswordField, Revealed};
use crate::screens::first_run::forms::{CURRENT_PASSWORD, PASSWORD, PASSWORD_REPEAT};
use crate::screens::notices::PasswordNews;
use crate::screens::notices::guide::GuideParts;
use crate::text::common::words as common;
use crate::text::first_run::{names, protect as protect_key, unlock as unlock_key};
use crate::text::password::{busy, compromised, end, form as key};
use crate::text::{Key, Message, NoArgs, Texts};

/// The id of the notice over the fields, which is a description of the first one.
const PASSWORD_SAID: &str = "password-said";

/// The id of the line that says that the fields are empty again.
const PASSWORD_CLEARED: &str = "password-cleared";

/// The id of what says which password to try first, while the change runs and
/// when it is not confirmed. The title has the focus then, and says it with this.
const PASSWORD_TO_TRY: &str = "password-to-try";

/// The two of them, as the description of the first field.
const SAID_AND_CLEARED: &str = "password-said password-cleared";

/// Tells the window whether a change that is not confirmed is `unseen`, so its
/// region says it aloud over every other page. It is taken back when the shell
/// leaves the window.
pub fn use_password_news(unseen: bool) {
    let news = try_use_context::<PasswordNews>();
    if let Some(news) = news {
        news.tell(unseen);
    }
    use_drop(move || {
        if let Some(news) = news {
            news.tell(false);
        }
    });
}

/// The page of the change `change`. `space_told` says that the notice of a space
/// at an end was shown: the repeat field is a new, empty one from then on.
#[component]
pub fn PasswordView(change: ChangeState, space_told: bool) -> Element {
    // One keyed item: a new key replaces the page, so the fields come back empty.
    let form_key = change.form_key();
    match change {
        ChangeState::Form { revealed, last, .. } => {
            let shows = last.map(|(op, _)| op.value());
            let last = last.map(|(_, why)| why);
            rsx! {
                for form_key in form_key {
                    ChangeForm { key: "{form_key}", revealed, last, shows, space_told }
                }
                Fixed { control: ShellControl::PasswordBack }
                Fixed { control: ShellControl::CompromisedOpen }
            }
        }
        ChangeState::Working { .. } => rsx! {
            Working {}
        },
        ChangeState::Done => rsx! {
            Changed {}
        },
        ChangeState::Unsure { closed } => rsx! {
            div { class: "paper-check",
                Title {
                    text: texts().plain(key::TITLE),
                    takes_focus: true,
                    described: PASSWORD_TO_TRY,
                }
                div { id: PASSWORD_TO_TRY, class: "paper-check",
                    Unsure { closed }
                }
                if !closed {
                    Footer {
                        end: rsx! {
                            Done { kind: ButtonKind::Primary }
                        },
                    }
                }
            }
        },
    }
}

/// What the form says under the new password: its help, which a refusal takes
/// the place of.
fn new_help(words: &Texts, said: Option<Said>) -> Option<Message> {
    match said {
        None => Some(words.plain(protect_key::PASSWORD_HELP)),
        Some(Said::Under(PasswordField::New, help)) => Some(words.plain(help)),
        Some(Said::Character(place)) => {
            Some(words.words(protect_key::CHARACTER_HELP, &character(place)))
        }
        Some(Said::Under(..) | Said::Notice(_) | Said::Memory(_)) => None,
    }
}

/// The form of the three fields, after the try that said `last`. `shows` is the
/// key of their Show controls, and `space_told` the one of the repeat field.
#[component]
fn ChangeForm(
    revealed: Revealed,
    last: Option<NotDone>,
    shows: Option<u64>,
    space_told: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let said = last.map(not_done);
    let notice = match said {
        Some(Said::Notice(notice)) => Some(rsx! {
            NoticeBox { notice }
        }),
        Some(Said::Memory(memory)) => Some(rsx! {
            Note {
                kind: NoteKind::Warn,
                title: words.plain(unlock_key::MEMORY_TITLE),
                text: words.words(unlock_key::MEMORY_SHORT, &memory),
            }
        }),
        Some(Said::Under(..) | Said::Character(_)) | None => None,
    };
    let under = |field: PasswordField| -> Option<Key<NoArgs>> {
        match said {
            Some(Said::Under(at, help)) if at == field => Some(help),
            _ => None,
        }
    };
    let faulty = match said {
        Some(Said::Under(field, _)) => Some(field),
        Some(Said::Character(_)) => Some(PasswordField::New),
        Some(Said::Notice(_) | Said::Memory(_)) | None => None,
    };
    let corrected = last.and_then(NotDone::to_correct);
    let cleared = last.is_some() && corrected.is_none();
    // The field to correct, the one with the fault, or the first one.
    let focused = corrected.or(faulty).unwrap_or(PasswordField::Current);
    let notes = match (notice.is_some(), cleared) {
        (true, true) => Some(SAID_AND_CLEARED),
        (true, false) => Some(PASSWORD_SAID),
        (false, true) => Some(PASSWORD_CLEARED),
        (false, false) => None,
    };
    let state = |field| {
        if faulty == Some(field) {
            FieldState::Error
        } else {
            FieldState::Ready
        }
    };
    let notes_of = |field| notes.filter(|_| field == focused);
    let toggle = move |field| desk.press(ShellControl::PasswordReveal(field));
    rsx! {
        div { class: "paper-check",
            Title { text: words.plain(key::TITLE) }
            if let Some(notice) = notice {
                div { id: PASSWORD_SAID, class: "paper-said", {notice} }
            } else {
                GateText { text: words.plain(key::BODY) }
            }
            form {
                id: FieldForm::Password.form(),
                // The button is drawn off while a field is empty.
                class: "stack gated",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Password, &event),
                SecretField {
                    name: CURRENT_PASSWORD,
                    label: words.plain(key::CURRENT),
                    shape: SecretShape::Password,
                    revealed: revealed.current,
                    reveal_name: words.plain(key::SHOW_CURRENT),
                    ontoggle: move |()| toggle(PasswordField::Current),
                    help: under(PasswordField::Current).map(|help| words.plain(help)),
                    state: state(PasswordField::Current),
                    notes: notes_of(PasswordField::Current),
                    autofocus: focused == PasswordField::Current,
                    shows,
                }
                SecretField {
                    name: PASSWORD,
                    label: words.plain(key::NEW),
                    shape: SecretShape::Password,
                    revealed: revealed.new,
                    reveal_name: words.plain(key::SHOW_NEW),
                    ontoggle: move |()| toggle(PasswordField::New),
                    help: new_help(&words, said),
                    state: state(PasswordField::New),
                    notes: notes_of(PasswordField::New),
                    autofocus: focused == PasswordField::New,
                    shows,
                }
                for space_told in std::iter::once(space_told) {
                    SecretField {
                        key: "{space_told}",
                        name: PASSWORD_REPEAT,
                        label: words.plain(key::REPEAT),
                        shape: SecretShape::Password,
                        revealed: revealed.repeat,
                        reveal_name: words.plain(protect_key::SHOW_REPEAT),
                        ontoggle: move |()| toggle(PasswordField::Repeat),
                        help: under(PasswordField::Repeat).map(|help| words.plain(help)),
                        state: state(PasswordField::Repeat),
                        notes: notes_of(PasswordField::Repeat),
                        autofocus: focused == PasswordField::Repeat,
                        shows,
                    }
                }
                if cleared {
                    p { id: PASSWORD_CLEARED, class: "field-help", "{words.plain(key::CLEARED)}" }
                }
                Footer {
                    start: rsx! {
                        BackButton {}
                    },
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: words.plain(again(last)) }
                    },
                }
            }
            div { class: "below-form",
                ActionButton {
                    form: ShellControl::CompromisedOpen.form().unwrap_or_default(),
                    kind: ButtonKind::Link,
                    label: words.plain(compromised::OPEN),
                    small: true,
                }
            }
        }
    }
}

/// "Back" to the Security and recovery page.
#[component]
fn BackButton() -> Element {
    rsx! {
        ActionButton {
            form: ShellControl::PasswordBack.form().unwrap_or_default(),
            kind: ButtonKind::Ghost,
            label: texts().plain(common::BACK),
        }
    }
}

/// "Done", with its form.
#[component]
fn Done(kind: ButtonKind) -> Element {
    rsx! {
        ActionButton {
            form: ShellControl::PasswordDone.form().unwrap_or_default(),
            kind,
            label: texts().plain(names::DONE),
        }
        Fixed { control: ShellControl::PasswordDone }
    }
}

/// The change runs: why it takes a moment, and which password to try if the app
/// closes now. The bar has no value, because nothing says how far it is.
#[component]
fn Working() -> Element {
    let words = texts();
    let title = words.plain(busy::TITLE);
    rsx! {
        div { class: "paper-check",
            Title { text: title.clone(), takes_focus: true, described: PASSWORD_TO_TRY }
            GateText { text: words.plain(unlock_key::UNLOCKING_BODY) }
            progress { class: "meter", "aria-label": title }
            div { id: PASSWORD_TO_TRY,
                NoteLine { kind: NoteKind::Info, text: words.plain(busy::TEXT) }
            }
            Footer {
                start: rsx! {
                    BackButton {}
                },
            }
        }
        Fixed { control: ShellControl::PasswordBack }
    }
}

/// The password was changed.
#[component]
fn Changed() -> Element {
    let words = texts();
    rsx! {
        div { class: "paper-check",
            div { class: "done-mark",
                Icon { name: IconName::Check, size: IconSize::Px28 }
            }
            Title { text: words.plain(end::DONE_TITLE), takes_focus: true }
            GateText { text: words.plain(end::DONE_TEXT) }
            GateText { text: words.plain(end::DONE_OLD_COPY) }
            Footer {
                end: rsx! {
                    Done { kind: ButtonKind::Primary }
                },
            }
        }
    }
}

/// The change is not confirmed. An account that is `closed` is said first.
#[component]
fn Unsure(closed: bool) -> Element {
    rsx! {
        if closed {
            NoticeBox { notice: CLOSED }
        }
        NoticeBox { notice: UNSURE }
    }
}

/// The notice of a change that is not confirmed, over a page that is not its
/// own, until "Done". A closed account has no "Done".
#[component]
pub fn UnsureNotice(change: ChangeState) -> Element {
    let ChangeState::Unsure { closed } = change else {
        return rsx! {};
    };
    rsx! {
        div { class: "shell-notice",
            Unsure { closed }
            if !closed {
                Done { kind: ButtonKind::Neutral }
            }
        }
    }
}

/// When a new password helps and when it does not, and how to make a new
/// account. It protects nothing by itself and says so. The change `change` goes
/// on behind it.
#[component]
pub fn CompromisedView(change: ChangeState) -> Element {
    let words = texts();
    rsx! {
        div { class: "paper-check",
            UnsureNotice { change }
            Title { text: words.plain(compromised::TITLE), takes_focus: true }
            for text in [compromised::COPIED, compromised::KEYS, compromised::SEEN] {
                GateText { text: words.plain(text) }
            }
            div { class: "below-form paper-check",
                GuideParts {}
            }
            Footer {
                start: rsx! {
                    ActionButton {
                        form: ShellControl::CompromisedBack.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(common::BACK),
                    }
                },
            }
        }
        Fixed { control: ShellControl::CompromisedBack }
    }
}
