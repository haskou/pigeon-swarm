// SPDX-License-Identifier: AGPL-3.0-only
//! The Security and recovery page of the settings: the password, how this device
//! is protected, the recovery seed with the account number, the devices, and what
//! helps an account that may be exposed; and over it the check of the paper copy.
//! The change of the password has a page of its own ([`super::password`]).
//!
//! The page shows no part of the seed. The check takes the whole seed in one
//! secret field, and its form is replaced at every submit and at every answer,
//! so the field is empty then. The account number that a match shows is the one
//! the shell holds, never one of the typed text.
//!
//! No answer is in a status region. The title of a match takes the focus once.
//! After any other answer the new empty field takes it, and the notice is its
//! description.
//!
//! The line about the clipboard is the one of the restore. It stands under the
//! field and beside a match, and never says that the clipboard is clear.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::password::{CompromisedView, PasswordView};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::code_box::{CodeBox, Help};
use crate::components::field::FieldState;
use crate::components::gate::Footer;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{NoteKind, NoteLine};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::strings::{Tone, restore as notices};
use crate::model::shell::strings::password::card;
use crate::model::shell::strings::security::{Said, not_right, protection};
use crate::model::shell::{ChangeState, NotRight, PasswordPage, SecurityPage};
use crate::port::first_run::{AccountNumber, Tier};
use crate::port::pasted_seed::PastedCopy;
use crate::screens::first_run::NoticeBox;
use crate::screens::first_run::ready::spoken;
use crate::text::common::words as common;
use crate::text::first_run::{check as group_check, names, unlock};
use crate::text::history::settings as menu;
use crate::text::password::{compromised, form};
use crate::text::security::{answer, check, page as key};
use crate::text::shell::account::NUMBER_MISSING;
use crate::text::spoken::SpokenWords;
use crate::text::{Message, UserText};

/// The id of what the last check said, which is the description of the field.
const PAPER_SAID: &str = "paper-said";

/// The page in the state `page`, on a device protected at `tier`, for the
/// account of `number`. `password` is the change of the password. `copy` is
/// what the backend does with a pasted copy of a seed that matched.
#[component]
pub fn SecurityView(
    page: SecurityPage,
    password: PasswordPage,
    tier: Option<Tier>,
    number: Option<AccountNumber>,
    copy: PastedCopy,
) -> Element {
    match page {
        SecurityPage::Overview => rsx! {
            Overview { change: password.state, tier, number }
        },
        SecurityPage::Password => rsx! {
            PasswordView { change: password.state }
        },
        SecurityPage::Compromised(_) => rsx! {
            CompromisedView { change: password.state }
        },
        SecurityPage::Right => rsx! {
            Right { number, copy }
        },
        SecurityPage::Typing { .. } | SecurityPage::Checking(_) => rsx! {
            PaperForm { page, copy }
        },
    }
}

/// The title of a page or a step. One that `takes_focus` is read when it comes,
/// with the words of the element whose id is `described`.
#[component]
pub(super) fn Title(
    text: Message,
    #[props(default)] takes_focus: bool,
    #[props(default)] described: Option<&'static str>,
) -> Element {
    rsx! {
        h1 {
            class: "settings-title",
            tabindex: takes_focus.then_some("-1"),
            autofocus: takes_focus,
            "aria-describedby": described,
            "{text}"
        }
    }
}

/// A card of the page: its title, and what it says.
#[component]
fn Card(title: Message, children: Element) -> Element {
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{title}" }
            {children}
        }
    }
}

/// A paragraph of a card.
#[component]
fn Text(text: Message) -> Element {
    rsx! {
        p { class: "settings-card-text", "{text}" }
    }
}

/// The page itself: its five cards.
#[component]
fn Overview(change: ChangeState, tier: Option<Tier>, number: Option<AccountNumber>) -> Element {
    let words = texts();
    rsx! {
        Title { text: words.plain(menu::MENU_SECURITY) }
        Text { text: words.plain(key::INTRO) }
        PasswordCard { change }
        ProtectionCard { tier }
        Card { title: words.plain(key::SEED_TITLE),
            Text { text: words.plain(key::SEED_ONCE) }
            Text { text: words.plain(key::SEED_PAPER) }
            div { class: "security-number",
                NumberLine { number }
                ActionButton {
                    form: ShellControl::PaperOpen.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::CHECK_OPEN),
                    small: true,
                }
            }
        }
        Card { title: words.plain(menu::MENU_DEVICES),
            Text { text: words.plain(key::DEVICES_TEXT) }
            div { class: "device-actions",
                ActionButton {
                    form: ShellControl::SecurityDevices.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::DEVICES_OPEN),
                    small: true,
                }
            }
        }
        Card { title: words.plain(key::EXPOSED_TITLE),
            Text { text: words.plain(key::EXPOSED_TEXT) }
            div { class: "device-actions",
                ActionButton {
                    form: ShellControl::CompromisedOpen.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(compromised::OPEN),
                    small: true,
                }
            }
        }
        Fixed { control: ShellControl::PaperOpen }
        Fixed { control: ShellControl::SecurityDevices }
        Fixed { control: ShellControl::CompromisedOpen }
    }
}

/// The card about the password: what became of the last change, while nobody read
/// its end, and the button that opens the page. While a change runs there is no
/// second one to ask for, so there is no button.
#[component]
fn PasswordCard(change: ChangeState) -> Element {
    let words = texts();
    let runs = matches!(change, ChangeState::Working { .. });
    rsx! {
        Card { title: words.plain(unlock::PASSWORD_LABEL),
            Text { text: words.plain(key::PASSWORD_TEXT) }
            if let Some(line) = card(&change) {
                p { class: "settings-card-strong", "{words.plain(line)}" }
            }
            if !runs {
                div { class: "device-actions",
                    ActionButton {
                        form: ShellControl::PasswordOpen.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(form::TITLE),
                        small: true,
                    }
                }
                Fixed { control: ShellControl::PasswordOpen }
            }
        }
    }
}

/// The look of the chip of the level `tier`.
const fn level_look(tier: Option<Tier>) -> (ChipKind, IconName) {
    match tier {
        Some(Tier::Hardware) => (ChipKind::Ok, IconName::Shield),
        Some(Tier::SystemLogin) => (ChipKind::Line, IconName::Lock),
        Some(Tier::PasswordOnly | Tier::Unrecognised) | None => (ChipKind::Warn, IconName::Alert),
    }
}

/// How this device is protected, and that the app blocks captures where it can.
#[component]
fn ProtectionCard(tier: Option<Tier>) -> Element {
    let words = texts();
    let said = protection(tier);
    let (kind, icon) = level_look(tier);
    rsx! {
        Card { title: words.plain(key::PROTECTION_TITLE),
            div { class: "device-chips",
                Chip { kind, icon, label: words.plain(said.label) }
            }
            if let Some(notice) = said.notice {
                NoticeBox { notice }
            }
            Text { text: words.plain(said.text) }
            Text { text: words.plain(key::CAPTURE) }
        }
    }
}

/// The account number beside its label, spelled for a screen reader when it has
/// the focus; or the line that says it is not available.
#[component]
fn NumberLine(number: Option<AccountNumber>) -> Element {
    let words = texts();
    let Some(number) = number else {
        return rsx! {
            p { class: "settings-card-text security-no-number", "{words.plain(NUMBER_MISSING)}" }
        };
    };
    let spoken_words = SpokenWords::of(&words);
    let label = words.plain(key::ACCOUNT_NUMBER);
    let said = spoken(number.text(), &spoken_words);
    rsx! {
        p { class: "settings-card-text",
            span { "{label}" }
            span {
                class: "device-fingerprint",
                tabindex: "0",
                lang: spoken_words.language().tag(),
                "aria-label": "{label}: {said}",
                span { "aria-hidden": "true", "{number.text()}" }
            }
        }
    }
}

/// What the last check said, over the form.
#[component]
fn LastCheck(last: NotRight) -> Element {
    let words = texts();
    let kind_of = |tone| match tone {
        Tone::Info => NoteKind::Info,
        Tone::Warn => NoteKind::Warn,
        Tone::Danger => NoteKind::Danger,
    };
    let notice = match not_right(&last) {
        Said::Notice(notice) => rsx! {
            NoticeBox { notice }
        },
        Said::Line(tone, line) => rsx! {
            NoteLine { kind: kind_of(tone), text: words.plain(line) }
        },
        Said::Groups(tone, line, groups) => rsx! {
            NoteLine { kind: kind_of(tone), text: words.listing(line, &groups) }
        },
    };
    rsx! {
        div { id: PAPER_SAID, class: "paper-said", {notice} }
    }
}

/// What happens to a pasted copy of the seed.
#[component]
fn ClipboardLine(copy: PastedCopy) -> Element {
    let words = texts();
    rsx! {
        p { class: "field-help", "{words.plain(notices::clipboard(copy))}" }
    }
}

/// The form that takes the seed from the paper, or the same form drawn off while
/// the seed is checked.
#[component]
fn PaperForm(page: SecurityPage, copy: PastedCopy) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let form_key = page.form_key();
    let (busy, revealed, last) = match page {
        SecurityPage::Typing { revealed, last } => (false, revealed, last),
        SecurityPage::Checking(_)
        | SecurityPage::Overview
        | SecurityPage::Right
        | SecurityPage::Password
        | SecurityPage::Compromised(_) => (true, false, None),
    };
    let first = !busy && last.is_none();
    let answered = last.is_some();
    let state = if busy {
        FieldState::Disabled
    } else {
        FieldState::Ready
    };
    rsx! {
        Title { text: words.plain(check::TITLE), takes_focus: first }
        // One keyed item: a new key replaces the notice and the form, so the
        // field comes back empty.
        for form_key in form_key {
            div { key: "{form_key}", class: "paper-check",
                if let Some((_, last)) = last.clone() {
                    LastCheck { last }
                }
                p { class: "gate-text", "{words.plain(check::BODY)}" }
                form {
                    id: FieldForm::PaperCopy.form(),
                    // Check is drawn off while the field is empty.
                    class: "stack gated",
                    onsubmit: move |event: FormEvent| desk.submit(FieldForm::PaperCopy, &event),
                    SecretField {
                        name: FieldForm::PaperCopy.field(),
                        label: words.plain(check::LABEL),
                        shape: SecretShape::WholeSeed,
                        revealed,
                        reveal_name: words.plain(check::SHOW),
                        ontoggle: move |()| desk.press(ShellControl::PaperReveal),
                        placeholder: words.plain(check::PLACEHOLDER),
                        state,
                        notes: answered.then_some(PAPER_SAID),
                        autofocus: answered,
                    }
                    // Not the help of the field, which is read before the answer.
                    ClipboardLine { copy }
                    Footer {
                        start: rsx! {
                            ActionButton {
                                form: ShellControl::PaperBack.form().unwrap_or_default(),
                                kind: ButtonKind::Ghost,
                                label: words.plain(common::BACK),
                            }
                        },
                        end: rsx! {
                            Button {
                                kind: ButtonKind::Primary,
                                label: words.plain(if busy { check::BUSY } else { group_check::CHECK }),
                                busy,
                            }
                        },
                    }
                }
            }
        }
        Fixed { control: ShellControl::PaperBack }
    }
}

/// The typed seed is the one of this account, whose number is `number`.
#[component]
fn Right(number: Option<AccountNumber>, copy: PastedCopy) -> Element {
    let words = texts();
    let text = if number.is_some() {
        answer::RIGHT_TEXT
    } else {
        answer::RIGHT_NO_NUMBER
    };
    let spoken_words = SpokenWords::of(&words);
    rsx! {
        div { class: "paper-check",
            div { class: "done-mark",
                Icon { name: IconName::Check, size: IconSize::Px28 }
            }
            Title { text: words.plain(answer::RIGHT_TITLE), takes_focus: true }
            p { class: "gate-text", "{words.plain(text)}" }
            if let Some(number) = number {
                CodeBox {
                    label: words.plain(key::ACCOUNT_NUMBER),
                    value: UserText::new(number.text().to_owned()),
                    spoken: UserText::new(spoken(number.text(), &spoken_words)),
                    spoken_lang: spoken_words.language().tag(),
                    help: Help::Words(Message::empty()),
                }
            }
            ClipboardLine { copy }
            Footer {
                end: rsx! {
                    ActionButton {
                        form: ShellControl::PaperBack.form().unwrap_or_default(),
                        kind: ButtonKind::Primary,
                        label: words.plain(names::DONE),
                    }
                },
            }
        }
        Fixed { control: ShellControl::PaperBack }
    }
}
