// SPDX-License-Identifier: AGPL-3.0-only
//! The own contact card, as the column of the add flow and the Account page of
//! the settings share it: one component, [`ContactCard`], in both places.
//!
//! The card is shown as a QR code and as text. The client writes no card to the
//! pasteboard: the person selects the text and copies it with the keys of the
//! system ([`CopyKeys`]). The element listens for `copy`, which carries no data, only to say
//! "Copied"; the copy itself is the webview's and is never stopped. The card is
//! public data: an account id and node addresses. Scanning, which only the add flow
//! offers, is not built.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::qr::QrTile;
use crate::components::texts::texts;
use crate::model::account_at::MISSING;
use crate::model::first_run::strings::Notice;
use crate::model::shell::strings::SCAN as SCAN_PART;
use crate::model::shell::strings::add::card_fault;
use crate::model::shell::{OwnCard, Qr, Shell};
use crate::port::chat::CardFault;
use crate::text::common::words as common;
use crate::text::shell::add as key;
use crate::text::{Key, NoArgs};

/// The id of the element that shows the own card.
pub const CARD_TEXT: &str = "shell-card-text";
/// The id of the marker of "Scan a code".
const SCAN_MARKER: &str = "shell-scan-marker";

/// The keys that copy a selected text on the system the app runs on, as a value
/// of the root context: the hint under the card names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKeys {
    /// Ctrl+C: every system but macOS.
    Control,
    /// Command+C: macOS.
    Command,
}

impl CopyKeys {
    /// The keys of the system `os`, a name of `std::env::consts::OS`.
    #[must_use]
    pub fn of_system(os: &str) -> Self {
        if os == "macos" {
            Self::Command
        } else {
            Self::Control
        }
    }

    /// The hint that names these keys.
    const fn hint(self) -> Key<NoArgs> {
        match self {
            Self::Control => key::COPY_HINT,
            Self::Command => key::COPY_HINT_MAC,
        }
    }
}

/// The line under the card: how to copy it, then that it was copied.
const fn under_card(copied: bool, keys: CopyKeys) -> Key<NoArgs> {
    if copied { key::COPIED } else { keys.hint() }
}

/// The QR code of the card, or the line that says there is none.
#[component]
fn CardQr(qr: Qr) -> Element {
    let words = texts();
    match qr {
        Qr::Matrix(matrix) => rsx! {
            QrTile {
                side: matrix.side(),
                dark: matrix.modules().to_vec(),
                label: words.plain(key::QR_LABEL),
            }
        },
        Qr::Unavailable => rsx! {
            p { class: "card-hint", "{words.plain(key::QR_UNAVAILABLE)}" }
        },
    }
}

/// What a card that could not be made says.
const fn fault_notice(fault: CardFault, lacks: bool) -> Notice {
    match fault {
        CardFault::Refused | CardFault::KeysNotConfirmed if lacks => MISSING,
        other => card_fault(other),
    }
}

/// What [`ContactCard`] draws, for every page under the shell.
#[derive(Clone, Copy)]
struct Held {
    /// The own card, as the model holds it.
    card: Memo<OwnCard>,
    /// The own node says that it does not have the account.
    lacks: Memo<bool>,
}

/// Gives the own card of `shell` to the pages under the calling scope.
pub(super) fn use_own_card(shell: Signal<Shell>) {
    let card = use_memo(move || shell.read().card.clone());
    let lacks = use_memo(move || shell.read().node_lacks_account());
    use_context_provider(|| Held { card, lacks });
}

/// The own card: its QR code, and beside or under it the text to copy. While the
/// own node says that it does not have the account, a card that the node refused
/// says that instead of "try again later": waiting mends nothing.
///
/// `in_dialog`: its heading is one level under the title of a dialog. Else it is
/// a section of a page.
#[component]
pub fn ContactCard(#[props(default)] in_dialog: bool) -> Element {
    let desk = use_context::<Desk>();
    let keys = use_context::<CopyKeys>();
    let held = use_context::<Held>();
    let (card, lacks) = ((held.card)(), (held.lacks)());
    let words = texts();
    rsx! {
        div { class: "own-card",
            if let OwnCard::Shown { qr, .. } = &card {
                CardQr { qr: qr.clone() }
            }
            div { class: "own-card-words",
                if in_dialog {
                    h3 { class: "card-title", "{words.plain(key::YOUR_CARD)}" }
                } else {
                    h2 { class: "settings-card-title", "{words.plain(key::YOUR_CARD)}" }
                }
                match card {
                    OwnCard::Idle | OwnCard::Loading => rsx! {
                        p { class: "card-loading", "{words.plain(key::CARD_LOADING)}" }
                    },
                    OwnCard::Shown { text, copied, .. } => rsx! {
                        div {
                            id: CARD_TEXT,
                            class: "card-text",
                            tabindex: "0",
                            "aria-label": words.plain(key::YOUR_CARD),
                            oncopy: move |_| desk.press(ShellControl::CardCopied),
                            "{text.as_text()}"
                        }
                        p { class: "card-hint", "{words.plain(under_card(copied, keys))}" }
                    },
                    OwnCard::Failed(fault) => rsx! {
                        NoticeBox { notice: fault_notice(fault, lacks) }
                        ActionButton {
                            form: ShellControl::RetryCard.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(common::TRY_AGAIN),
                        }
                    },
                }
            }
            Fixed { control: ShellControl::RetryCard }
        }
    }
}

/// The column of the add flow: the own card, and the way to scan a code.
#[component]
pub fn CardColumn() -> Element {
    let words = texts();
    rsx! {
        aside { class: "card-column",
            ContactCard { in_dialog: true }
            // Not built yet: scan a code.
            Unbuilt { part: SCAN_PART, anchor: SCAN_MARKER }
            ActionButton {
                form: ShellControl::Scan.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::SCAN),
                marker: SCAN_MARKER,
                small: true,
            }
            Fixed { control: ShellControl::Scan }
        }
    }
}
