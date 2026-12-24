// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of the shell: an open that failed, a node that hands over only a
//! part of the messages, and the messages from senders this device cannot name
//! yet, in the main pane; and the banner of every screen while another node
//! answers for the saved one.

use dioxus::prelude::*;

use super::handlers::{ShellControl, more_form};
use super::parts::PersonNote;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::inert;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::components::untrusted::MessageBody;
use crate::model::account_at::MISSING;
use crate::model::shell::link::can_retry;
use crate::model::shell::strings::nodes::BANNER;
use crate::model::shell::strings::{PARTLY, UNNAMED, start_fault};
use crate::model::shell::{Cuts, Link, LocalLine, MessageKey, Shell};
use crate::port::chat::{LinkState, StartFault};
use crate::text::UserText;
use crate::text::common::words;
use crate::text::history::settings::MENU_NODE;

/// The notice of the link: an open that failed, with "Try again" where a new
/// open can mend it, or a node that hands over only a part of the messages. That
/// one has no button: the runtime keeps reading by itself. It is left out while
/// the node says that it does not have the account (`lacks`), which says more.
///
/// A node that takes no new accounts can be mended by its owner, or by choosing
/// another node: that notice has the way to the Nodes page too.
#[component]
pub fn LinkNotice(link: Link, lacks: bool) -> Element {
    let fault = match link {
        Link::OpenFailed(fault) => fault,
        Link::Open(LinkState::Partly) if lacks => return rsx! {},
        Link::Open(LinkState::Partly) => {
            return rsx! {
                div { class: "shell-notice",
                    NoticeBox { notice: PARTLY }
                }
            };
        }
        Link::Opening
        | Link::Open(
            LinkState::Connected
            | LinkState::Unreachable
            | LinkState::DeviceRemoved
            | LinkState::Closed,
        ) => return rsx! {},
    };
    rsx! {
        div { class: "shell-notice",
            NoticeBox { notice: start_fault(fault) }
            if can_retry(fault) {
                div { class: "actions",
                    ActionButton {
                        form: ShellControl::RetryStart.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: texts().plain(words::TRY_AGAIN),
                    }
                    if fault == StartFault::RegistrationClosed {
                        ActionButton {
                            form: ShellControl::BannerNodes.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: texts().plain(MENU_NODE),
                        }
                    }
                }
                Fixed { control: ShellControl::RetryStart }
            }
        }
    }
}

/// Whether a notice with the button to the Nodes page is drawn: one of the top
/// row, or that of an open the node refused, which no page of the settings has.
#[must_use]
pub fn lead_to_nodes(shell: &Shell) -> bool {
    let closed = shell.link == Link::OpenFailed(StartFault::RegistrationClosed);
    shell.own_node.banner().is_some()
        || shell.node_lacks_account()
        || (closed && shell.settings.is_none())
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
                ToNodes { behind_dialog }
            }
        }
    }
}

/// The notice of every page while the own node says that it does not have the
/// account. It has no close control. `way` as in [`OtherNodeBanner`].
#[component]
pub fn NodeAccountBanner(way: bool, behind_dialog: bool) -> Element {
    rsx! {
        div { class: "tier-banner",
            NoticeBox { notice: MISSING }
            if way {
                ToNodes { behind_dialog }
            }
        }
    }
}

/// The button of a notice in the top row that opens the Nodes page. The root of
/// the shell draws its one form.
#[component]
fn ToNodes(behind_dialog: bool) -> Element {
    rsx! {
        div { class: "actions", "inert": inert(behind_dialog),
            ActionButton {
                form: ShellControl::BannerNodes.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: texts().plain(MENU_NODE),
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
