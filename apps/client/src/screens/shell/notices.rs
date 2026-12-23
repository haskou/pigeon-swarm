// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of the shell: an open that failed and the messages from senders
//! this device cannot name yet, in the main pane; and the banner of every
//! screen while another node answers for the saved one.

use dioxus::prelude::*;

use super::handlers::{ShellControl, more_form};
use super::parts::PersonNote;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::inert;
use crate::components::texts::texts;
use crate::components::untrusted::MessageBody;
use crate::model::shell::link::can_retry;
use crate::model::shell::strings::nodes::BANNER;
use crate::model::shell::strings::{REQUEST_TEXTS, UNNAMED, start_fault};
use crate::model::shell::{Cuts, Link, LocalLine, MessageKey};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::UserText;
use crate::text::common::words;
use crate::text::history::settings::MENU_NODE;

/// The notice of an open that failed, with "Try again" where a new open can
/// mend it.
#[component]
pub fn OpenNotice(link: Link) -> Element {
    let Link::OpenFailed(fault) = link else {
        return rsx! {};
    };
    rsx! {
        div { class: "shell-notice",
            NoticeBox { notice: start_fault(fault) }
            if can_retry(fault) {
                ActionButton {
                    form: ShellControl::RetryStart.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: texts().plain(words::TRY_AGAIN),
                }
                Fixed { control: ShellControl::RetryStart }
            }
        }
    }
}

/// The banner of every screen while another node answers at `name`, the name
/// and port of the saved node. It has no close control. `way` says whether it
/// has the button to the Nodes page: not on that page itself. While a dialog
/// is open the button takes no focus and no press.
#[component]
pub fn OtherNodeBanner(name: UserText, way: bool, behind_dialog: bool) -> Element {
    rsx! {
        div { class: "tier-banner",
            PersonNote { notice: BANNER, name }
            if way {
                div { class: "actions", "inert": inert(behind_dialog),
                    ActionButton {
                        form: ShellControl::BannerNodes.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: texts().plain(MENU_NODE),
                    }
                    Fixed { control: ShellControl::BannerNodes }
                }
            }
        }
    }
}

/// The messages from senders this device cannot name yet, newest last. `cuts`
/// says how much of each is drawn.
#[component]
pub fn UnnamedNotice(messages: Vec<LocalLine>, cuts: Cuts) -> Element {
    let desk = use_context::<Desk>();
    if messages.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "shell-notice",
            NoticeBox { notice: UNNAMED }
            // Not built yet: the messages of a request, kept until it is
            // accepted or deleted.
            Unbuilt { part: REQUEST_TEXTS }
            for (key, text) in messages.into_iter().map(|one| (MessageKey::Session(one.number), one.text)) {
                MessageBody {
                    key: "{more_form(key, None)}",
                    text: UserText::new(text.as_text().to_owned()),
                    pieces: cuts.pieces(key),
                    completed: cuts.completed(key),
                    form: more_form(key, None),
                    onmore: move |()| desk.press(ShellControl::MoreText(key)),
                }
            }
        }
    }
}
