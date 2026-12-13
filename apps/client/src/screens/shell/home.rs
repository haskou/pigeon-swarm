// SPDX-License-Identifier: AGPL-3.0-only
//! The home: the way to add someone (the add flow), and the note of a username that is not
//! published.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::icon::IconName;
use crate::components::logo::Logo;
use crate::model::shell::strings::{self as text, PUBLISH_FLOW};
use crate::port::chat::{Findable, Me};
use crate::screens::shell::bridge::{NoticeBox, Unbuilt};

/// The id of the marker of "Publish my username".
const PUBLISH_MARKER: &str = "shell-publish-username-marker";

/// The home. `empty` when the side column has no chat; the note of the
/// username shows only when it is not published.
#[component]
pub fn Home(me: Option<Me>, empty: bool) -> Element {
    let not_published = me.is_some_and(|me| me.findable == Findable::NotPublished);
    rsx! {
        section { class: "home",
            div { class: "home-box",
                Logo {}
                if empty {
                    h1 { class: "home-title", "{text::QUIET_TITLE}" }
                    p { class: "home-body", "{text::QUIET_BODY}" }
                }
                div { class: "home-actions",
                    ActionButton {
                        form: ShellControl::AddContact.form().unwrap_or_default(),
                        kind: ButtonKind::Primary,
                        label: text::ADD_CONTACT,
                        icon: IconName::Plus,
                    }
                    // Opens the add flow, whose column shows the own contact card.
                    ActionButton {
                        form: ShellControl::ShareInvite.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: text::SHARE_INVITE,
                        icon: IconName::Link,
                    }
                }
                if not_published {
                    div { class: "home-publish",
                        NoticeBox { notice: text::NOT_PUBLISHED }
                        // Not built yet: publish the username.
                        Unbuilt { part: PUBLISH_FLOW, anchor: PUBLISH_MARKER }
                        ActionButton {
                            form: ShellControl::PublishUsername.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: text::PUBLISH_USERNAME,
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
