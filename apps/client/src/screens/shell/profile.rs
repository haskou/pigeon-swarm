// SPDX-License-Identifier: AGPL-3.0-only
//! The own profile on the Account page: the header with the name and the bio,
//! and the form that edits them.
//!
//! The name and the bio are text that a person chose: the name is drawn as an
//! isolated text node and the bio as lines of text, never as markup. The
//! avatar and the banner are the flat placeholder of the design: the client
//! never decodes or draws a picture, so no `img` exists here, and the pictures
//! that are chosen, changed or removed are markers. The username has a page of
//! its own (`username`).

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::username::UsernameChip;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::texts::texts;
use crate::components::untrusted::{Untrusted, Written};
use crate::model::shell::account::OwnUsername;
use crate::model::shell::strings::UPLOAD_PICTURE;
use crate::model::shell::strings::profile::read_fault;
use crate::model::shell::strings::username::username_chip;
use crate::model::shell::{EditState, ProfilePage, ProfileRead};
use crate::port::profile::{MAX_BIO_CHARS, MAX_NAME_BYTES, PictureState, ProfileView};
use crate::screens::first_run::forms::DISPLAY_NAME;
use crate::text::UserText;
use crate::text::arguments::Figured;
use crate::text::first_run::names as name_key;
use crate::text::profile::page as key;
use crate::text::shell::account as account_key;
use crate::text::shell::side;

/// The name of the bio field.
pub const BIO: &str = "bio";

/// The lines the bio field shows: a bio may hold line breaks.
const BIO_LINES: Option<u8> = Some(3);

/// The id of the marker of the picture controls.
const PICTURE_MARKER: &str = "shell-profile-picture-marker";

/// The limit of the display name, as its help line takes it.
const NAME_LIMIT: Figured = Figured {
    count: MAX_NAME_BYTES as u64,
};
/// The limit of the bio, as its help line takes it.
const BIO_LIMIT: Figured = Figured {
    count: MAX_BIO_CHARS as u64,
};

/// Whether a picture is held that this client does not show.
const fn holds_picture(picture: PictureState) -> bool {
    matches!(picture, PictureState::Present)
}

/// The avatar and the banner of the design: flat fills, with the initial of
/// the name on the avatar. `held` when the profile holds a picture the client
/// does not draw.
#[component]
pub fn Placeholders(name: UserText, held: bool) -> Element {
    rsx! {
        div { class: "profile-top",
            div { class: "profile-banner", "aria-hidden": "true" }
            div { class: "profile-avatar",
                Avatar { initial: initial_of(&name), size: AvatarSize::Px84 }
            }
        }
        if held {
            // Not built yet: show the picture a profile holds.
            Unbuilt { part: crate::model::shell::strings::RECEIVED_PICTURE }
        }
    }
}

/// The header of the Account page: the own name and bio and the way to edit
/// them, or why they could not be read.
#[component]
pub fn ProfileHeader(read: ProfileRead) -> Element {
    let words = texts();
    match read {
        ProfileRead::Idle => rsx! {},
        ProfileRead::Loading(_) => rsx! {
            p { class: "settings-card-text", "{words.plain(key::LOADING)}" }
        },
        ProfileRead::Failed(fault) => rsx! {
            NoticeBox { notice: read_fault(fault) }
            div { class: "actions",
                ActionButton {
                    form: ShellControl::ProfileRetry.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(crate::text::common::words::TRY_AGAIN),
                }
            }
            Fixed { control: ShellControl::ProfileRetry }
        },
        ProfileRead::Loaded(profile) => rsx! {
            Held { profile }
        },
    }
}

/// The profile that is held, or the header of a person who signed none yet.
#[component]
fn Held(profile: Option<ProfileView>) -> Element {
    let words = texts();
    let (name, bio, held) = profile.map_or((None, None, false), |view| {
        let held = holds_picture(view.avatar) || holds_picture(view.banner);
        let name = (!view.name.is_empty()).then(|| UserText::new(view.name.text().to_owned()));
        let bio = (!view.bio.is_empty()).then(|| UserText::new(view.bio.text().to_owned()));
        (name, bio, held)
    });
    let initial_name = name
        .clone()
        .unwrap_or_else(|| UserText::new(words.plain(side::NO_OWN_NAME).to_string()));
    rsx! {
        section { class: "profile-head",
            Placeholders { name: initial_name.clone(), held }
            div { class: "profile-who",
                h2 { class: "profile-name",
                    if let Some(name) = name {
                        Untrusted { text: name }
                    } else {
                        "{words.plain(side::NO_OWN_NAME)}"
                    }
                }
                ActionButton {
                    form: ShellControl::ProfileEdit.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::EDIT),
                }
            }
            if let Some(bio) = bio {
                Written { text: bio }
            }
        }
        Fixed { control: ShellControl::ProfileEdit }
    }
}

/// Whether the form that edits the profile is open: the page has a title of
/// its own.
#[must_use]
pub const fn form_open(profile: &ProfilePage) -> bool {
    !matches!(profile.edit, EditState::Closed)
}

/// The form that edits the profile: the display name and the bio, the pictures
/// with their markers, the way to the page of the username, and Cancel and
/// Save.
#[component]
pub fn EditView(profile: ProfilePage, username: OwnUsername) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let held = match profile.read {
        ProfileRead::Loaded(held) => held,
        ProfileRead::Idle | ProfileRead::Loading(_) | ProfileRead::Failed(_) => None,
    };
    let (typed, problem, busy) = match profile.edit {
        EditState::Editing { typed, problem } => (typed, problem, false),
        EditState::Publishing { entry, .. } => (Some(entry), None, true),
        EditState::Closed => (None, None, false),
    };
    let name = typed.as_ref().map_or_else(
        || held.as_ref().map(|view| view.name.text().to_owned()),
        |entry| Some(entry.name.text().to_owned()),
    );
    let bio = typed.as_ref().map_or_else(
        || held.as_ref().map(|view| view.bio.text().to_owned()),
        |entry| Some(entry.bio.text().to_owned()),
    );
    let shown_name = UserText::new(name.clone().unwrap_or_default());
    let state = if busy {
        FieldState::Disabled
    } else {
        FieldState::Ready
    };
    let chip = username_chip(&username);
    let handle = match username {
        OwnUsername::Named(held) => Some(held.name),
        OwnUsername::Unknown | OwnUsername::NotPublished => None,
    };
    rsx! {
        p { class: "settings-card-text", "{words.plain(key::EDIT_INTRO)}" }
        if let Some(fault) = problem {
            NoticeBox { notice: crate::model::shell::strings::profile::save_fault(fault) }
        }
        Placeholders { name: shown_name, held: false }
        // Not built yet: choose, change and remove a picture.
        Unbuilt { part: UPLOAD_PICTURE, anchor: PICTURE_MARKER }
        div { class: "actions",
            ActionButton {
                form: ShellControl::ChangeBanner.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::BANNER_CHANGE),
                marker: PICTURE_MARKER,
                small: true,
            }
            ActionButton {
                form: ShellControl::ChangePicture.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::PICTURE_CHANGE),
                marker: PICTURE_MARKER,
                small: true,
            }
            ActionButton {
                form: ShellControl::RemovePicture.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::PICTURE_REMOVE),
                marker: PICTURE_MARKER,
                small: true,
            }
        }
        form {
            id: FieldForm::Profile.form(),
            class: "stack",
            onsubmit: move |event: FormEvent| desk.submit(FieldForm::Profile, &event),
            Field {
                name: DISPLAY_NAME,
                label: words.plain(name_key::DISPLAY_NAME_LABEL),
                help: words.words(key::DISPLAY_NAME_LIMIT, &NAME_LIMIT),
                value: name.map(UserText::new),
                state,
            }
            Field {
                name: BIO,
                label: words.plain(key::BIO_LABEL),
                help: words.words(key::BIO_LIMIT, &BIO_LIMIT),
                value: bio.map(UserText::new),
                state,
                lines: BIO_LINES,
            }
        }
        div { class: "profile-username",
            div { class: "profile-username-words",
                p { class: "field-label", "{words.plain(account_key::HANDLE_LABEL)}" }
                if let Some(handle) = handle {
                    p { class: "account-name", Untrusted { text: UserText::new(handle) } }
                }
                if let Some(chip) = chip {
                    UsernameChip { chip }
                }
            }
            ActionButton {
                form: ShellControl::ChangeUsername.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::USERNAME_CHANGE),
                small: true,
            }
        }
        div { class: "actions",
            ActionButton {
                form: ShellControl::ProfileCancel.form().unwrap_or_default(),
                kind: ButtonKind::Ghost,
                label: words.plain(key::CANCEL),
                busy,
            }
            Button {
                kind: ButtonKind::Primary,
                label: words.plain(key::SAVE),
                form: FieldForm::Profile.form(),
                busy,
            }
        }
        Fixed { control: ShellControl::ProfileCancel }
        Fixed { control: ShellControl::ChangeBanner }
        Fixed { control: ShellControl::ChangePicture }
        Fixed { control: ShellControl::RemovePicture }
        Fixed { control: ShellControl::ChangeUsername }
    }
}
