// SPDX-License-Identifier: AGPL-3.0-only
//! Small pieces the views of the contacts share: a line and a notice with a
//! username of the user or a node address in it, the account number, the box that says who a
//! question is about, the chip of a trust, and the safety number.
//!
//! - A name is always text the client did not write: it is drawn isolated in a
//!   `bdi`, never in an attribute. The words around it come from the messages the
//!   model names by key.
//! - Where the person decides about an account, its number stands with the name:
//!   whole, on a line of its own under it ([`AccountLine`]), and said before it
//!   ([`SpokenAccount`]), so no name can stand in its place. The number is not a
//!   verification: it changes no chip.
//! - Where the person only looks for a chat, the start of the number stands in
//!   the same place and look, while another account can be shown by a name like
//!   this one ([`MarkLine`], [`SpokenMark`]).

use dioxus::prelude::*;

use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::ButtonKind;
use crate::components::chip::{Chip, ChipKind};
use crate::components::doing::Work;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{NoteKind, NoticeBox};
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::components::untrusted::{Sentence, Untrusted};
use crate::components::user_colour::UserColour;
use crate::model::shell::official::is_marked;
use crate::model::shell::strings::trust::chip;
use crate::model::shell::strings::{Line, NAME_NOTES, PersonNotice};
use crate::model::shell::{NoteSays, ShortNumber, Subject};
use crate::port::chat::{ContactName, SafetyNumber, Trust};
use crate::port::first_run::AccountNumber;
use crate::text::look::ChipTone;
use crate::text::requests::request;
use crate::text::shell::{name as name_text, side, trust};
use crate::text::spoken::SpokenWords;
use crate::text::{Message, Named, UserText};

/// The words of `line`, with `name` isolated where the message puts it.
#[component]
pub fn LineView(line: Line, name: UserText) -> Element {
    let words = texts();
    match line {
        Line::Plain(key) => rsx! { "{words.plain(key)}" },
        Line::Named(key) => rsx! {
            Sentence { parts: words.sentence(key, &Named, &[name]) }
        },
    }
}

/// "Lock Pigeon Swarm", first in the foot of a dialog, while `waiting`: the
/// dialog waits for its call and cannot be closed, and the user menu behind it
/// is inert. It submits the one form of the lock, which the root of the shell
/// holds. A dialog that shows it gives another `step` when it comes and goes.
#[component]
pub fn LockWhile(waiting: bool) -> Element {
    let words = texts();
    rsx! {
        if waiting {
            div { class: "dialog-lock",
                ActionButton {
                    form: ShellControl::Lock.form().unwrap_or_default(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(side::USER_MENU_LOCK),
                    icon: IconName::Lock,
                }
            }
        }
    }
}

/// A notice with `name` in its title or its sentence: the markup of
/// [`Note`](crate::components::note::Note), with the name isolated.
#[component]
pub fn PersonNote(notice: PersonNotice, name: UserText) -> Element {
    let kind = NoteKind::of(notice.tone);
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: kind.icon(), size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title",
                    LineView { line: notice.title, name: name.clone() }
                }
                p { class: "note-text",
                    LineView { line: notice.text, name }
                }
            }
        }
    }
}

/// The icon of a trust chip of a tone: the alert on every one to look at, as
/// the design draws it; none on any other.
#[must_use]
pub const fn chip_icon(tone: ChipTone) -> Option<IconName> {
    match tone {
        ChipTone::Good | ChipTone::Quiet => None,
        ChipTone::Warn => Some(IconName::Alert),
    }
}

/// The chip of the trust the account library stores.
#[component]
pub fn TrustChip(trust: Trust) -> Element {
    let (tone, label) = chip(trust);
    rsx! {
        Chip { kind: ChipKind::of(tone), label: texts().plain(label), icon: chip_icon(tone) }
    }
}

/// "Not official", at a name that an account chose
/// ([`is_marked`]). It has the look of
/// "Not verified".
#[component]
pub fn NotOfficialChip() -> Element {
    rsx! {
        Chip {
            kind: ChipKind::Warn,
            label: texts().plain(trust::CHIP_NOT_OFFICIAL),
            icon: chip_icon(ChipTone::Warn),
        }
    }
}

/// An account number as it is drawn: whole, on a line of its own under the name.
/// It is not read aloud: [`SpokenAccount`] says it.
#[component]
pub fn AccountLine(number: AccountNumber) -> Element {
    account_line(number.text(), true)
}

/// The start of an account number, drawn as [`AccountLine`] draws a whole one.
/// It says that there are two accounts, and never who one is.
#[component]
pub fn MarkLine(mark: ShortNumber) -> Element {
    account_line(mark.text(), mark.is_whole())
}

/// The groups `groups` of an account number, with "…" when they are not `whole`.
fn account_line(groups: &str, whole: bool) -> Element {
    rsx! {
        span { class: "account-line", "aria-hidden": "true",
            "{texts().plain(request::ACCOUNT_LABEL)} "
            span { class: "request-number", "{groups}" }
            if !whole {
                " …"
            }
        }
    }
}

/// An account number as a screen reader says it, one character at a time. It
/// stands before the name, so the words of the app come first.
#[component]
pub fn SpokenAccount(number: AccountNumber) -> Element {
    spoken_account(number.text())
}

/// The start of an account number, said as [`SpokenAccount`] says a whole one.
#[component]
pub fn SpokenMark(mark: ShortNumber) -> Element {
    spoken_account(mark.text())
}

/// The groups `groups` of an account number, said before a name.
fn spoken_account(groups: &str) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let said = spoken(groups, &spoken_words);
    rsx! {
        span { class: "for-assistive",
            "{words.plain(request::ACCOUNT_LABEL)} "
            span { class: "account-said", lang: spoken_words.language().tag(), "{said}" }
            ", "
        }
    }
}

/// The name to draw beside an account number: none for a contact that nobody
/// named. Its `name` is the account number itself, which is drawn once, on the
/// line of the app.
#[must_use]
pub fn beside_number(name: &ContactName) -> Option<UserText> {
    name.is_named()
        .then(|| UserText::new(name.text().to_owned()))
}

/// A name with its account number, in a row of a list. `name` is `None` for a
/// contact that nobody named ([`beside_number`]). `sign` is a chip at the name.
#[component]
pub fn NameLines(
    name: Option<UserText>,
    number: AccountNumber,
    #[props(default)] sign: Option<Element>,
) -> Element {
    rsx! {
        span { class: "found-words",
            SpokenAccount { number: number.clone() }
            if let Some(name) = name {
                span { class: "found-name",
                    Untrusted { text: name }
                }
            }
            AccountLine { number }
            if let Some(sign) = sign {
                span { class: "name-sign", {sign} }
            }
        }
    }
}

/// A name after a label of the app, each an element of its own.
#[component]
pub fn LabelledName(label: Message, name: UserText) -> Element {
    rsx! {
        p { class: "labelled-name",
            span { class: "labelled-name-label", "{label}" }
            " "
            Untrusted { text: name }
        }
    }
}

/// The id of the box that says who a dialog is about: the dialog is described by
/// it. One dialog is open at a time.
pub const WHO_ID: &str = "dialog-who";

/// The id of [`NodesNote`].
const NODES_ID: &str = "dialog-nodes";

/// The ids that describe a question with a [`NodesNote`]: who it is about, then
/// the note.
pub const WHO_AND_NODES: &str = "dialog-who dialog-nodes";

/// What the owners of the nodes of a person see, in the question before the
/// press that makes the app connect to them. The dialog is described by it after
/// [`WHO_ID`], so a screen reader says it with the question.
#[component]
pub fn NodesNote(children: Element) -> Element {
    rsx! {
        div { id: NODES_ID, {children} }
    }
}

/// Who a dialog is about: `mark`, `label` over the `name`, the account number,
/// and `children`, the chip of the trust among them. `name` is `None` for an
/// account whose name is not known. A `whole` name is a heading with every line
/// it needs; any other has two lines at most.
#[component]
pub fn Who(
    mark: Element,
    #[props(default)] label: Option<Message>,
    name: Option<Element>,
    number: AccountNumber,
    #[props(default)] whole: bool,
    children: Element,
) -> Element {
    rsx! {
        div { class: "who-box", id: WHO_ID,
            {mark}
            div { class: "who-words",
                SpokenAccount { number: number.clone() }
                if let Some(label) = label {
                    p { class: "who-label", "{label}" }
                }
                if let Some(name) = name {
                    if whole {
                        h3 { class: "who-name", {name} }
                    } else {
                        p { class: "who-name two-lines", {name} }
                    }
                }
                AccountLine { number }
                {children}
            }
        }
    }
}

/// The contact `subject` a question is about, as it was shown when the question
/// opened. `trust` is the trust in its keys now, when the contact is still
/// listed.
#[component]
pub fn ContactWho(subject: Subject, trust: Option<Trust>) -> Element {
    let name = UserText::new(subject.name.text().to_owned());
    let beside = beside_number(&subject.name);
    let marked = is_marked(trust, &subject.name);
    rsx! {
        Who {
            mark: rsx! {
                Avatar {
                    initial: initial_of(&name),
                    size: AvatarSize::Px40,
                    colour: UserColour::of(subject.account.bytes()),
                }
            },
            label: beside.is_some().then(|| texts().plain(name_text::SHOWN_AS)),
            name: beside.map(|name| rsx! {
                Untrusted { text: name }
            }),
            number: subject.number,
            if let Some(trust) = trust {
                TrustChip { trust }
            }
            if marked {
                NotOfficialChip {}
            }
        }
    }
}

/// The note on the name of a question about one account, which `says` where it
/// is. The other two are laid out behind it and not seen.
#[component]
pub fn NameNoteBox(says: NoteSays) -> Element {
    rsx! {
        div { class: "note-slot",
            for (place, (state, notice)) in NAME_NOTES.into_iter().enumerate() {
                div {
                    key: "{place}",
                    class: (state != says).then_some("unseen"),
                    "aria-hidden": (state != says).then_some("true"),
                    NoticeBox { notice }
                }
            }
        }
    }
}

/// What the status region of a question says while its own call does not run: a
/// name that came late, unless `failed` says that a call failed since.
#[must_use]
pub fn late_name(says: NoteSays, failed: bool) -> Option<Work> {
    (says == NoteSays::Late && !failed).then_some(Work::NameCameLate)
}

/// The safety number, in its 12 groups of 5 digits.
#[component]
pub fn SafetyBlock(number: SafetyNumber) -> Element {
    rsx! {
        div { class: "safety-number",
            for (place, group) in number.groups().iter().enumerate() {
                span { key: "{place}", class: "safety-group", "{group}" }
            }
        }
    }
}
