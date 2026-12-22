// SPDX-License-Identifier: AGPL-3.0-only
//! The mapping of the profile calls: the faults of the library that a test can
//! build to one state of the port, a picture to its state with no byte, and the
//! next version of the own profile, which keeps the pictures the held version
//! has. A refused text and a store fault come from the library only, so
//! `tests/chat_backend.rs` proves them against a real node.

use pigeon_sdk::error::{SdkError, TransportError};
use pigeon_sdk::{HandleError, PictureView, ProfilePicture};

use super::{next_edit, picture_state, profile_fault};
use crate::port::first_run::DisplayName;
use crate::port::profile::{BioText, PictureState, ProfileEntry, ProfileFault};

/// What the person typed: the name "Ada" and the bio "Climbing".
fn entry() -> ProfileEntry {
    ProfileEntry {
        name: DisplayName::typed("Ada".to_owned()),
        bio: BioText::typed("Climbing".to_owned()),
    }
}

/// A picture of the library with the bytes `bytes`.
fn shown(bytes: &[u8]) -> PictureView {
    PictureView::Shown(ProfilePicture::from_webp(bytes.to_vec()))
}

#[test]
fn a_closed_account_and_a_full_queue_have_their_own_faults() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(profile_fault(&error), ProfileFault::Closed);
    }
    assert_eq!(profile_fault(&HandleError::Busy), ProfileFault::Busy);
}

#[test]
fn each_refusal_of_the_library_has_its_own_fault() {
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::OwnDeviceRemoved)),
        ProfileFault::DeviceRemoved
    );
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::ProfileStale)),
        ProfileFault::Stale
    );
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::ProfileAccountUnknown)),
        ProfileFault::NodeRefused
    );
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::NotServedBack)),
        ProfileFault::NodeRefused
    );
}

#[test]
fn a_node_that_does_not_answer_and_one_that_refuses_are_told_apart() {
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        ))),
        ProfileFault::Unreachable
    );
    assert_eq!(
        profile_fault(&HandleError::Sdk(SdkError::Transport(
            TransportError::UnexpectedResponse
        ))),
        ProfileFault::NodeRefused
    );
}

#[test]
fn any_other_error_is_the_generic_fault() {
    let other = HandleError::Sdk(SdkError::NothingReceived);
    assert_eq!(profile_fault(&other), ProfileFault::Unclassified);
}

#[test]
fn a_picture_is_only_whether_it_is_there_and_never_its_bytes() {
    assert_eq!(picture_state(&PictureView::Absent), PictureState::Absent);
    assert_eq!(picture_state(&shown(b"RIFF")), PictureState::Present);
    assert_eq!(picture_state(&PictureView::Dropped), PictureState::Dropped);
}

#[test]
fn the_next_version_keeps_both_pictures_the_held_version_has() {
    let edit = next_edit(&entry(), &shown(b"avatar"), &shown(b"banner"));
    assert_eq!(edit.display_name, "Ada");
    assert_eq!(edit.bio, "Climbing");
    assert_eq!(
        edit.avatar.as_ref().map(ProfilePicture::webp),
        Some(&b"avatar"[..])
    );
    assert_eq!(
        edit.banner.as_ref().map(ProfilePicture::webp),
        Some(&b"banner"[..])
    );
}

#[test]
fn a_picture_that_is_absent_or_was_dropped_is_not_put_back() {
    let edit = next_edit(&entry(), &PictureView::Absent, &PictureView::Dropped);
    assert_eq!(edit.avatar, None);
    assert_eq!(edit.banner, None);
}

#[test]
fn only_the_picture_that_is_held_is_kept() {
    let edit = next_edit(&entry(), &shown(b"avatar"), &PictureView::Absent);
    assert!(edit.avatar.is_some());
    assert_eq!(edit.banner, None);
}
