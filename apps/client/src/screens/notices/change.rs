// SPDX-License-Identifier: AGPL-3.0-only
//! One change of the own devices, with its answers: what this device saw, what
//! it means when the person did not do it, and the question. It says neither
//! who made the change nor what became of any message.

use dioxus::prelude::*;

use super::{Fixed, NoticeControl, counted};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::doing::{Doing, Work};
use crate::components::gate::{AlertTone, Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::note::{Note, NoteKind, NoteLine};
use crate::components::seed_line::SeedLine;
use crate::components::texts::texts;
use crate::model::first_run::notices::{ChangeNote, Drawn, Phase};
use crate::model::shell::time::{clock, day_line};
use crate::port::notices::{ChangePart, OwnAnswer, OwnChange, OwnChangeKind};
use crate::screens::first_run::ready::spoken;
use crate::screens::shell::OffsetHandle;
use crate::screens::shell::conversation::offset_at;
use crate::text::arguments::{Counted, Figured};
use crate::text::notices::{answer, change as key, kind, seed};
use crate::text::shell::{devices, notice, time};
use crate::text::spoken::SpokenWords;
use crate::text::{Message, Texts};

/// The id of what the notice says over its heading: the heading names it, so
/// it is read with it.
const NOTE_ID: &str = "notices-note";

/// How the buttons of the answers are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Buttons {
    /// In their place, and no press does anything yet.
    NotReady,
    /// They can be pressed.
    Ready,
    /// They are off while this runs.
    Busy,
}

impl Buttons {
    const fn of(phase: Phase) -> Self {
        match phase {
            Phase::Waiting => Self::NotReady,
            Phase::Ready => Self::Ready,
            Phase::Saving(_) | Phase::Rereading => Self::Busy,
        }
    }
}

/// The card of the change `drawn`. `after` is how many changes wait after it,
/// and `round` the number of this drawing, which every press carries.
#[component]
pub fn ChangeCard(drawn: Drawn, after: usize, round: u64) -> Element {
    let words = texts();
    let Drawn {
        change,
        note,
        phase,
    } = drawn;
    let (title, tone) = heading(&words, &change);
    let ready = Buttons::of(phase);
    rsx! {
        GateCard { width: GateWidth::Broad,
            if note.is_some() || after > 0 {
                div { id: NOTE_ID, class: "notice-notes",
                    if after > 0 {
                        p { class: "notice-more", "{words.words(key::MORE, &counted(after))}" }
                    }
                    if let Some(note) = note {
                        {said_over(&words, note)}
                    }
                }
            }
            GateAlert {
                text: title,
                tone,
                focus: true,
                described: (note.is_some() || after > 0).then_some(NOTE_ID),
            }
            {parts(&words, &change)}
            SeedLine {
                text: words.plain(seed::LINE),
                link: words.plain(seed::HELP_LINK),
                form: NoticeControl::Guide.form(),
            }
            p { class: "notice-question", "{words.plain(answer::QUESTION)}" }
            // Keyed, so the button that can be pressed is another element than
            // the one that could not: a press that began before the wait ended
            // is a press on neither.
            for waits in [ready == Buttons::NotReady] {
                Answers { key: "{waits}", ready, phase, round }
            }
        }
    }
}

/// The heading of a change: the title of its one part, or for several the title
/// of the part that hits this device, or that the devices changed.
fn heading(words: &Texts, change: &OwnChange) -> (Message, AlertTone) {
    let first = change.parts().first();
    let tone = match first.map(|part| part.kind) {
        Some(OwnChangeKind::ThisDeviceRemoved) => AlertTone::Danger,
        Some(
            OwnChangeKind::ThisDeviceDisplaced
            | OwnChangeKind::ObservationFull
            | OwnChangeKind::DeviceAdded
            | OwnChangeKind::DeviceAddedAndRemoved
            | OwnChangeKind::SiblingRemoved,
        )
        | None => AlertTone::Warn,
    };
    let title = match first {
        Some(part) if change.parts().len() == 1 || part.kind.hits_this_device() => {
            said(words, part).0
        }
        Some(_) | None => words.plain(key::TITLE),
    };
    (title, tone)
}

/// The title and the text of the part `part`.
fn said(words: &Texts, part: &ChangePart) -> (Message, Message) {
    let (title, text) = match part.kind {
        OwnChangeKind::DeviceAdded => (kind::ADDED_TITLE, kind::ADDED_TEXT),
        OwnChangeKind::DeviceAddedAndRemoved => match part.count {
            Some(count) => {
                let count = Counted {
                    count: u64::from(count),
                };
                return (
                    words.words(kind::ADDED_REMOVED_MANY_TITLE, &count),
                    words.plain(kind::ADDED_REMOVED_MANY_TEXT),
                );
            }
            None => (kind::ADDED_REMOVED_TITLE, kind::ADDED_REMOVED_TEXT),
        },
        OwnChangeKind::SiblingRemoved => (kind::SIBLING_TITLE, kind::SIBLING_TEXT),
        OwnChangeKind::ThisDeviceRemoved => (notice::OPEN_DEVICE_REMOVED_TITLE, kind::REMOVED_TEXT),
        OwnChangeKind::ThisDeviceDisplaced => (kind::DISPLACED_TITLE, kind::DISPLACED_TEXT),
        OwnChangeKind::ObservationFull => (kind::FULL_TITLE, kind::FULL_TEXT),
    };
    (words.plain(title), words.plain(text))
}

/// The box over the heading.
fn said_over(words: &Texts, note: ChangeNote) -> Element {
    match note {
        ChangeNote::NotSaved => rsx! {
            Note {
                kind: NoteKind::Danger,
                title: words.plain(answer::NOT_SAVED_TITLE),
                text: words.plain(answer::NOT_SAVED_TEXT),
            }
        },
        ChangeNote::ListChanged => rsx! {
            NoteLine { kind: NoteKind::Info, text: words.plain(key::CHANGED) }
        },
    }
}

/// What the change says: the text and the facts of its one part, or every part
/// of it, in an area that scrolls and that the keyboard reaches.
fn parts(words: &Texts, change: &OwnChange) -> Element {
    if let [part] = change.parts() {
        return rsx! {
            GateText { text: said(words, part).1 }
            PartFacts { part: part.clone() }
        };
    }
    let count = u64::try_from(change.parts().len()).unwrap_or(u64::MAX);
    let line = words.words(key::PARTS, &Figured { count });
    rsx! {
        GateText { text: line.clone() }
        div {
            class: "notice-parts",
            role: "group",
            tabindex: "0",
            "aria-label": line,
            for (place, part) in change.parts().iter().enumerate() {
                section { key: "{place}", class: "notice-part",
                    h2 { class: "notice-part-title", "{said(words, part).0}" }
                    GateText { text: said(words, part).1 }
                    PartFacts { part: part.clone() }
                }
            }
        }
    }
}

/// The facts of a part: the whole fingerprint, when it names a device, and when
/// this device saw it.
#[component]
fn PartFacts(part: ChangePart) -> Element {
    let words = texts();
    let offsets = use_context::<OffsetHandle>().0;
    let seen_ms = part.seen_unix_s.saturating_mul(1_000);
    let offset = offset_at(offsets.as_ref(), seen_ms);
    let day = words.words(time::DAY, &day_line(seen_ms, offset));
    let clock = words.words(time::CLOCK, &clock(seen_ms, offset));
    let spoken_words = SpokenWords::of(&words);
    let fingerprint = part.fingerprint.map(|text| {
        let said = spoken(&text.text().replace('-', " "), &spoken_words);
        (text.text().to_owned(), said)
    });
    rsx! {
        dl { class: "facts",
            if let Some((shown, said)) = fingerprint {
                div { class: "fact",
                    dt { class: "fact-key", "{words.plain(devices::FINGERPRINT)}" }
                    dd { class: "fact-value",
                        span { class: "device-fingerprint", "aria-hidden": "true", "{shown}" }
                        span { class: "for-assistive", lang: spoken_words.language().tag(), "{said}" }
                    }
                }
            }
            div { class: "fact",
                dt { class: "fact-key", "{words.plain(key::SEEN)}" }
                dd { class: "fact-value", "{day}, {clock}" }
            }
        }
    }
}

/// The two answers, of equal weight, and "Decide later", which answers nothing.
#[component]
fn Answers(ready: Buttons, phase: Phase, round: u64) -> Element {
    let words = texts();
    let now = match phase {
        Phase::Saving(OwnAnswer::Mine | OwnAnswer::NotMine) => Some(Work::SavingAnswer),
        Phase::Rereading => Some(Work::ReadingNotices),
        Phase::Waiting | Phase::Ready => None,
    };
    rsx! {
        div { class: "choices",
            AnswerButton {
                control: NoticeControl::NotMine,
                kind: ButtonKind::Neutral,
                label: words.plain(answer::NOT_MINE),
                wide: true,
                ready,
                round,
            }
            AnswerButton {
                control: NoticeControl::Mine,
                kind: ButtonKind::Neutral,
                label: words.plain(answer::MINE),
                wide: true,
                ready,
                round,
            }
        }
        div {
            // The region is there before its words, so they are read out.
            Doing { now }
            GateText { text: words.plain(answer::NOTE) }
        }
        div { class: "notice-foot",
            Footer {
                start: rsx! {
                    p { class: "notice-later", "{words.plain(answer::LATER_NOTE)}" }
                },
                end: rsx! {
                    AnswerButton {
                        control: NoticeControl::Later,
                        kind: ButtonKind::Ghost,
                        label: words.plain(answer::LATER),
                        ready,
                        round,
                    }
                },
            }
        }
    }
}

/// The button of `control`, with its form when it can be pressed. One that is
/// not ready has the same size and place, and is no button of any form.
#[component]
fn AnswerButton(
    control: NoticeControl,
    kind: ButtonKind,
    label: Message,
    #[props(default)] wide: bool,
    ready: Buttons,
    round: u64,
) -> Element {
    match ready {
        Buttons::NotReady => rsx! {
            Button { kind, label, wide, waiting: true }
        },
        Buttons::Ready | Buttons::Busy => rsx! {
            ActionButton { form: control.form(), kind, label, wide, busy: ready == Buttons::Busy }
            Fixed { control, round }
        },
    }
}
