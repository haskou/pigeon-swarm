// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port about profiles: the own profile, its
//! publication, and the profile of a contact.
//!
//! The account library checks every rule of a profile (the length of a name,
//! the characters of a bio, the pictures) and verifies every profile it
//! shows; the client adds no check. A picture never leaves this module as
//! bytes: [`view_of`] reads only whether a picture is there. A new version of
//! the own profile repeats the pictures the held version has, because an edit
//! is the whole next version and one without them would drop a picture that
//! another device set.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    AccountId, Handle, HandleError, NodeRoles, PictureView, ProfileEdit, PublicProfile,
};

use super::super::mapping::{Reach, reach};
use super::session::SharedState;
use crate::port::chat::AccountKey;
use crate::port::profile::{
    MAX_BIO_CHARS, MAX_NAME_BYTES, PictureState, ProfileBio, ProfileEntry, ProfileFault,
    ProfileName, ProfileView,
};

// The limits that the page names are the ones of the account library.
const _: () = assert!(
    MAX_NAME_BYTES == pigeon_sdk::MAX_DISPLAY_NAME_BYTES
        && MAX_BIO_CHARS == pigeon_sdk::MAX_BIO_CHARS
);

/// Why a profile was not read or published.
pub(super) const fn profile_fault(error: &HandleError) -> ProfileFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => ProfileFault::Closed,
        HandleError::Busy => ProfileFault::Busy,
        HandleError::Sdk(SdkError::OwnDeviceRemoved) => ProfileFault::DeviceRemoved,
        HandleError::Sdk(SdkError::ProfileRefused(_)) => ProfileFault::Refused,
        HandleError::Sdk(SdkError::ProfileStale) => ProfileFault::Stale,
        HandleError::Sdk(SdkError::Transport(transport)) => match reach(transport) {
            Reach::Unreachable => ProfileFault::Unreachable,
            Reach::Refused => ProfileFault::NodeRefused,
            Reach::AddressRefused => ProfileFault::Unclassified,
        },
        HandleError::Sdk(SdkError::ProfileAccountUnknown | SdkError::NotServedBack) => {
            ProfileFault::NodeRefused
        }
        HandleError::Sdk(SdkError::Store(_)) => ProfileFault::Store,
        _ => ProfileFault::Unclassified,
    }
}

/// What the profile holds of one picture. The picture itself is dropped
/// here. A state the client does not know counts as not shown.
pub(super) const fn picture_state(picture: &PictureView) -> PictureState {
    match picture {
        PictureView::Absent => PictureState::Absent,
        PictureView::Shown(_) => PictureState::Present,
        _ => PictureState::Dropped,
    }
}

/// The profile of the port for `profile`, which a node holds as `published`
/// says.
fn view_of(profile: &PublicProfile, published: bool) -> ProfileView {
    ProfileView {
        name: ProfileName::new(profile.display_name().to_owned()),
        bio: ProfileBio::new(profile.bio().to_owned()),
        avatar: picture_state(profile.avatar()),
        banner: picture_state(profile.banner()),
        published,
    }
}

/// The next version of the own profile: what was typed, and the avatar and
/// the banner of the held version, if it holds them.
pub(super) fn next_edit(
    entry: &ProfileEntry,
    avatar: &PictureView,
    banner: &PictureView,
) -> ProfileEdit {
    let mut edit = ProfileEdit::new(entry.name.text(), entry.bio.text());
    if let PictureView::Shown(avatar) = avatar {
        edit = edit.with_avatar(avatar.clone());
    }
    if let PictureView::Shown(banner) = banner {
        edit = edit.with_banner(banner.clone());
    }
    edit
}

/// The handle, and the roles of the node the account was published on.
fn base(shared: &SharedState) -> Result<(Handle, NodeRoles), ProfileFault> {
    let (handle, node) = super::calls::base(shared).ok_or(ProfileFault::Closed)?;
    let roles = super::calls::roles_of(&node).ok_or(ProfileFault::Unclassified)?;
    Ok((handle, roles))
}

/// The handle and the account of the contact `key`.
fn contact(shared: &SharedState, key: AccountKey) -> Result<(Handle, AccountId), ProfileFault> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(ProfileFault::Closed)?;
    let account = session
        .accounts
        .get(&key)
        .copied()
        .ok_or(ProfileFault::Unclassified)?;
    Ok((session.handle.clone(), account))
}

/// The port call `own_profile`.
pub(super) async fn own_profile(shared: &SharedState) -> Result<Option<ProfileView>, ProfileFault> {
    let handle = super::calls::stored(shared).ok_or(ProfileFault::Closed)?;
    let own = handle
        .own_profile()
        .await
        .map_err(|error| profile_fault(&error))?;
    Ok(own.map(|own| view_of(own.profile(), own.is_published())))
}

/// The port call `publish_profile`.
pub(super) async fn publish_profile(
    shared: &SharedState,
    entry: &ProfileEntry,
) -> Result<ProfileView, ProfileFault> {
    let (handle, roles) = base(shared)?;
    let held = handle
        .own_profile()
        .await
        .map_err(|error| profile_fault(&error))?;
    let (avatar, banner) = held
        .as_ref()
        .map_or((&PictureView::Absent, &PictureView::Absent), |held| {
            (held.profile().avatar(), held.profile().banner())
        });
    let edit = next_edit(entry, avatar, banner);
    let published = handle
        .publish_own_profile(&roles, edit)
        .await
        .map_err(|error| profile_fault(&error))?;
    Ok(view_of(published.profile(), published.is_published()))
}

/// The port call `contact_profile`.
pub(super) async fn contact_profile(
    shared: &SharedState,
    key: AccountKey,
) -> Result<Option<ProfileView>, ProfileFault> {
    let (handle, account) = contact(shared, key)?;
    held_profile(&handle, &account).await
}

/// The port call `refresh_contact_profile`.
pub(super) async fn refresh_contact_profile(
    shared: &SharedState,
    key: AccountKey,
) -> Result<Option<ProfileView>, ProfileFault> {
    let (handle, account) = contact(shared, key)?;
    let card = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.cards.get(&key).cloned());
    // A node that cannot be asked, and an account with none, leave the profile that is held.
    if super::calls::base(shared).is_some() {
        super::calls::fetch_name(&handle, card.as_ref()).await;
    }
    held_profile(&handle, &account).await
}

/// The profile the account library holds for `account`, verified again.
async fn held_profile(
    handle: &Handle,
    account: &AccountId,
) -> Result<Option<ProfileView>, ProfileFault> {
    let held = handle
        .contact_profile(account)
        .await
        .map_err(|error| profile_fault(&error))?;
    Ok(held.map(|profile| view_of(&profile, true)))
}

#[cfg(test)]
mod tests;
