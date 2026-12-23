// SPDX-License-Identifier: AGPL-3.0-only
//! The column of the add flow that shares the own contact card.
//!
//! The card is shown as a QR code and as text. The client writes no card to the
//! pasteboard: the person selects the text and copies it with the keys of the
//! system. The element listens for `copy`, which carries no data, only to say
//! "Copied"; the copy itself is the webview's and is never stopped. The card is
//! public data: an account id and node addresses. Scanning is not built.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::qr::QrTile;
use crate::components::texts::texts;
use crate::model::shell::strings::SCAN as SCAN_PART;
use crate::model::shell::strings::add::card_fault;
use crate::model::shell::{OwnCard, Qr};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::common::words as common;
use crate::text::shell::add as key;

/// The id of the element that shows the own card.
pub const CARD_TEXT: &str = "shell-card-text";
/// The id of the marker of "Scan a code".
const SCAN_MARKER: &str = "shell-scan-marker";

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

/// The own card, as the model holds it.
#[component]
pub fn CardColumn(card: OwnCard) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    rsx! {
        aside { class: "card-column",
            if let OwnCard::Shown { qr, .. } = &card {
                CardQr { qr: qr.clone() }
            }
            h3 { class: "card-title", "{words.plain(key::YOUR_CARD)}" }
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
                    p { class: "card-hint", if copied { "{words.plain(key::COPIED)}" } else { "{words.plain(key::COPY_HINT)}" } }
                },
                OwnCard::Failed(fault) => rsx! {
                    NoticeBox { notice: card_fault(fault) }
                    ActionButton {
                        form: ShellControl::RetryCard.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(common::TRY_AGAIN),
                    }
                },
            }
            // Not built yet: scan a code.
            Unbuilt { part: SCAN_PART, anchor: SCAN_MARKER }
            ActionButton {
                form: ShellControl::Scan.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::SCAN),
                marker: SCAN_MARKER,
                small: true,
            }
            Fixed { control: ShellControl::RetryCard }
            Fixed { control: ShellControl::Scan }
        }
    }
}
