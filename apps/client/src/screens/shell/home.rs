// SPDX-License-Identifier: AGPL-3.0-only
//! The home: the way to add someone (the add flow), and the note of a username that is not
//! published.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::Opener;
use crate::components::icon::IconName;
use crate::components::logo::Logo;
use crate::components::texts::texts;
use crate::model::shell::account::none_published;
use crate::model::shell::strings::NOT_PUBLISHED;
use crate::port::chat::Me;
use crate::screens::first_run::NoticeBox;
use crate::text::shell::home as key;

/// The home. `empty` when the store said that there is no chat and no contact;
/// the note of the username shows only when none is published, and not while a
/// withdrawal waits for the node.
#[component]
pub fn Home(me: Option<Me>, empty: bool) -> Element {
    let words = texts();
    let not_published = me.as_ref().is_some_and(none_published);
    rsx! {
        section { class: "home",
            div { class: "home-box",
                Logo {}
                if empty {
                    h1 { class: "home-title", "{words.plain(key::QUIET_TITLE)}" }
                    p { class: "home-body", "{words.plain(key::QUIET_BODY)}" }
                }
                div { class: "home-actions",
                    Opener {
                        form: ShellControl::AddContact.form().unwrap_or_default(),
                        kind: ButtonKind::Primary,
                        label: words.plain(key::ADD_CONTACT),
                        icon: IconName::Plus,
                    }
                    // Opens the add flow, whose column shows the own contact card.
                    Opener {
                        form: ShellControl::ShareInvite.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(key::SHARE_INVITE),
                        icon: IconName::Link,
                    }
                }
                if not_published {
                    div { class: "home-publish",
                        NoticeBox { notice: NOT_PUBLISHED }
                        // Opens the page of the username in the settings.
                        ActionButton {
                            form: ShellControl::PublishUsername.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(key::PUBLISH_USERNAME),
                            icon: IconName::Globe,
                            small: true,
                        }
                        Fixed { control: ShellControl::PublishUsername }
                    }
                }
            }
            Fixed { control: ShellControl::AddContact }
            Fixed { control: ShellControl::ShareInvite }
        }
    }
}
