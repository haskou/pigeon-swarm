// SPDX-License-Identifier: AGPL-3.0-only
//! The column of the add flow that shares the own contact card.
//!
//! The client cannot write to the pasteboard: the card is shown as text the
//! person selects and copies with the keys of the system. The element listens
//! for `copy`, which carries no data, only to say "Copied"; the copy itself is
//! the webview's and is never stopped. The card is public data: an account id
//! and node addresses. The QR code and the scan are not built.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::marker::MarkerKind;
use crate::components::texts::texts;
use crate::model::shell::OwnCard;
use crate::model::shell::strings::add::card_fault;
use crate::model::shell::strings::{QR_CODE, SCAN as SCAN_PART};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::common::words as common;
use crate::text::shell::add as key;

/// The id of the element that shows the own card.
pub const CARD_TEXT: &str = "shell-card-text";
/// The id of the marker of "Scan a code".
const SCAN_MARKER: &str = "shell-scan-marker";

/// The own card, as the model holds it.
#[component]
pub fn CardColumn(card: OwnCard) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    rsx! {
        aside { class: "card-column",
            h3 { class: "card-title", "{words.plain(key::YOUR_CARD)}" }
            match card {
                OwnCard::Idle | OwnCard::Loading => rsx! {
                    p { class: "card-loading", "{words.plain(key::CARD_LOADING)}" }
                },
                OwnCard::Shown { text, copied } => rsx! {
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
            // Not built yet: the own card as a QR code.
            Unbuilt { part: QR_CODE, kind: MarkerKind::Panel }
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
