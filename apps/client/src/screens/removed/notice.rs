// SPDX-License-Identifier: AGPL-3.0-only
//! The screen that says that this device was removed from its account: what it
//! can still do, and what a change that the person did not make means. It says
//! neither who removed the device nor what happened to the messages elsewhere.

use dioxus::prelude::*;

use super::{Fixed, RemovedControl};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::note::{Note, NoteKind};
use crate::components::seed_line::SeedLine;
use crate::components::texts::texts;
use crate::screens::notices::{NoticeControl, retry_label};
use crate::text::notices::{kind, seed, this_device, unreadable as not_read};
use crate::text::shell::{notice, side};

/// The card. `unreadable` is set when the changes of the own devices cannot be
/// read: the card says so and offers a new read, and the messages can still be
/// read.
#[component]
pub fn RemovedNotice(#[props(default)] unreadable: Option<bool>) -> Element {
    let words = texts();
    rsx! {
        div { class: "stage",
            main { class: "window",
                GateCard { width: GateWidth::Broad,
                    GateAlert { text: words.plain(notice::OPEN_DEVICE_REMOVED_TITLE), focus: true }
                    GateText { text: words.plain(kind::REMOVED_TEXT) }
                    SeedLine {
                        text: words.plain(seed::LINE),
                        link: words.plain(seed::HELP_LINK),
                        form: NoticeControl::Guide.form(),
                    }
                    if let Some(reading) = unreadable {
                        Note {
                            kind: NoteKind::Warn,
                            title: words.plain(not_read::TITLE),
                            text: words.plain(not_read::REMOVED_TEXT),
                        }
                        Footer {
                            end: rsx! {
                                ActionButton {
                                    form: NoticeControl::Retry.form(),
                                    kind: ButtonKind::Neutral,
                                    label: retry_label(reading),
                                    busy: reading,
                                }
                            },
                        }
                    }
                    Footer {
                        start: rsx! {
                            ActionButton {
                                form: RemovedControl::Lock.form().unwrap_or_default(),
                                kind: ButtonKind::Neutral,
                                label: words.plain(side::USER_MENU_LOCK),
                            }
                        },
                        end: rsx! {
                            ActionButton {
                                form: RemovedControl::Read.form().unwrap_or_default(),
                                kind: ButtonKind::Neutral,
                                label: words.plain(this_device::READ),
                            }
                        },
                    }
                }
                Fixed { control: RemovedControl::Lock }
                Fixed { control: RemovedControl::Read }
            }
        }
    }
}
