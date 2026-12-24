// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of a profile folder that holds no account to open and takes no new
//! one.
//!
//! Each stands in the place of the first screen, says what the folder holds and
//! offers only what helps there. The words of the page describe the button that
//! has the focus. One page deletes something: the question about a key file with
//! no messages file. "Keep it" comes first and has the focus there, the answer
//! that deletes stands apart under it, and no button takes a press before the
//! question stood for the wait of every such question. It asks no password, for
//! there is nothing left to check one against.

use dioxus::prelude::*;

use super::Act;
use super::finishing::QuestionWait;
use super::handlers::Control;
use crate::components::button::{Button, ButtonKind};
use crate::components::gate::{AlertTone, Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::texts::texts;
use crate::model::first_run::FolderPage;
use crate::model::removed::strings::remains;
use crate::screens::removed::deletion::{DeletingCard, EndCard, FolderBox, profile_folder};
use crate::text::common::words as common;
use crate::text::first_run::{existing, no_key, unlock, welcome};
use crate::text::removed::{delete, key_file, stopped};
use crate::text::{Key, NoArgs};

/// The id of the words of a page.
const SAID: &str = "folder-said";

/// The page `page`.
#[component]
pub fn FolderView(page: FolderPage) -> Element {
    let card = match page {
        FolderPage::KeyFileAlone { waiting } => rsx! { Question { waiting } },
        FolderPage::KeyFileKept => rsx! {
                    Card { title: stopped::TITLE, said: [stopped::TEXT, delete::COPY_TEXT],
                        Footer { end: rsx! {
         Way { control: Control::FolderClose, label: unlock::CLOSE_APP_LABEL, main: true }
        } }
                    }
                },
        FolderPage::Deleting => rsx! { DeletingCard {} },
        FolderPage::Ended(end) => {
            let form = |control: Control, offered: bool| offered.then(|| control.form());
            rsx! {
                EndCard {
                    page: remains(end),
                    said: SAID,
                    again: form(Control::FolderReadAgain, page.offers_again()),
                    goes_on: form(Control::FolderContinue, page.offers_continue()),
                    close: form(Control::FolderClose, page.offers_close()),
                }
            }
        }
        FolderPage::UnusableKeyFile => rsx! {
                    Card { title: key_file::TITLE, said: [key_file::TEXT],
                        Footer {
                            start: rsx! {
         Way { control: Control::FolderClose, label: unlock::CLOSE_APP_LABEL }
        },
                            end: rsx! {
         Way { control: Control::FolderNew, label: existing::RESTORE_TITLE, main: true }
        },
                        }
                    }
                },
        FolderPage::DatabaseAlone => rsx! {
                    Card { title: no_key::TITLE, said: [no_key::TEXT, no_key::PUT_BACK],
                        WhereItIs {}
                        Footer {
                            start: rsx! {
         Way { control: Control::FolderClose, label: unlock::CLOSE_APP_LABEL }
        },
                            end: rsx! {
         Way { control: Control::FolderNew, label: no_key::NEW_FOLDER, main: true }
        },
                        }
                    }
                },
        FolderPage::NotRead => rsx! {
                    Card {
                        title: welcome::FOLDER_UNUSABLE_TITLE,
                        said: [welcome::FOLDER_UNUSABLE_TEXT],
                        Footer { start: rsx! {
         Way { control: Control::FolderNew, label: existing::RESTORE_TITLE }
        } }
                        Footer {
                            start: rsx! {
         Way { control: Control::FolderClose, label: unlock::CLOSE_APP_LABEL }
        },
                            end: rsx! {
         Way { control: Control::FolderReadAgain, label: common::TRY_AGAIN, main: true }
        },
                        }
                    }
                },
        FolderPage::Missing => rsx! {
                    Card {
                        title: welcome::FOLDER_MISSING_TITLE,
                        said: [welcome::FOLDER_MISSING_TEXT],
                        Footer { end: rsx! {
         Way { control: Control::FolderClose, label: unlock::CLOSE_APP_LABEL, main: true }
        } }
                    }
                },
    };
    let asks = matches!(page, FolderPage::KeyFileAlone { .. });
    let forms = [
        (Control::FolderKeep, asks),
        (Control::FolderDelete, asks),
        (Control::FolderReadAgain, page.offers_again()),
        (Control::FolderContinue, page.offers_continue()),
        (Control::FolderNew, page.offers_a_new_folder()),
        (Control::FolderClose, page.offers_close()),
    ];
    let offered = forms.into_iter().filter(|(_, offered)| *offered);
    rsx! {
        {card}
        for (control, _) in offered {
            Act { key: "{control.form()}", control }
        }
    }
}

/// The button of the way `control`. The `main` one of a page has the focus, and
/// what the page says describes it.
#[component]
fn Way(control: Control, label: Key<NoArgs>, #[props(default)] main: bool) -> Element {
    let words = texts();
    rsx! {
        Button {
            kind: if main { ButtonKind::Primary } else { ButtonKind::Neutral },
            label: words.plain(label),
            form: control.form(),
            autofocus: main,
            described: main.then(|| SAID.to_owned()),
        }
    }
}

/// The profile folder. One that would be drawn as another one is left out, with
/// its label.
#[component]
fn WhereItIs() -> Element {
    let folder = profile_folder();
    rsx! {
        if let Some(folder) = folder {
            FolderBox { folder }
        }
    }
}

/// A page with the title `title`, the paragraphs `said` and its ways on.
#[component]
fn Card(title: Key<NoArgs>, #[props(into)] said: Vec<Key<NoArgs>>, children: Element) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Broad,
            div { id: SAID, class: "stack",
                GateAlert { text: words.plain(title), tone: AlertTone::Warn }
                for text in said {
                    GateText { text: words.plain(text) }
                }
            }
            {children}
        }
    }
}

/// The question about a key file with no messages file. No button is ready
/// while it is `waiting`.
#[component]
fn Question(waiting: bool) -> Element {
    let words = texts();
    rsx! {
        Card { title: stopped::TITLE, said: [stopped::TEXT, delete::COPY_TEXT],
            Footer {
                start: rsx! {
                    Button {
                        kind: ButtonKind::Primary,
                        label: words.plain(delete::KEEP),
                        form: Control::FolderKeep.form(),
                        autofocus: true,
                        waiting,
                        described: SAID.to_owned(),
                    }
                },
            }
            div { class: "below-form stack",
                Footer {
                    start: rsx! {
                        Button {
                            kind: ButtonKind::Danger,
                            label: words.plain(stopped::DELETE),
                            form: Control::FolderDelete.form(),
                            waiting,
                        }
                    },
                }
            }
        }
        if waiting {
            QuestionWait {}
        }
    }
}
