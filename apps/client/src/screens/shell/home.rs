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
use crate::model::shell::strings::{NOT_PUBLISHED, PUBLISH_FLOW};
use crate::port::chat::{Findable, Me};
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::shell::home as key;

/// The id of the marker of "Publish my username".
const PUBLISH_MARKER: &str = "shell-publish-username-marker";

/// The home. `empty` when the side column has no chat; the note of the
/// username shows only when it is not published.
#[component]
pub fn Home(me: Option<Me>, empty: bool) -> Element {
    let words = texts();
    let not_published = me.is_some_and(|me| me.findable == Findable::NotPublished);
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
                        // Not built yet: publish the username.
                        Unbuilt { part: PUBLISH_FLOW, anchor: PUBLISH_MARKER }
                        ActionButton {
                            form: ShellControl::PublishUsername.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(key::PUBLISH_USERNAME),
                            marker: PUBLISH_MARKER,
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
