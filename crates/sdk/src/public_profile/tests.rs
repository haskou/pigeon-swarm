// SPDX-License-Identifier: AGPL-3.0-only
//! The types of the public profile print no personal text and have no `Display` or serde.

use std::fmt::{Debug, Display};

use pigeon_core::profile_record::check_received_pictures;
use pigeon_crypto::identity_records::profile::{ProfileContent, VerifiedProfile};
use serde::Serialize;

use super::*;
use crate::{
    test_profile_net::{Peer, webp},
    test_type_probes::implements,
};

const NAME: &str = "SENTINEL-NAME-7f3a";
const BIO: &str = "SENTINEL-BIO-91c2";

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

fn shown() -> PublicProfile {
    let contact = Peer::new(SEED);
    let content = ProfileContent {
        display_name: NAME.to_owned(),
        bio: BIO.to_owned(),
        avatar_thumbnail: Some(
            pigeon_core::profile_record::PictureSlot::Avatar.thumbnail(webp(192, 192)),
        ),
        ..ProfileContent::default()
    };
    let bytes = contact.profile_of(3, content);
    let verified = VerifiedProfile::verify(&bytes, &contact.keys(), None).unwrap();
    let profile = PublicProfile::of(&verified, check_received_pictures(verified.content()));
    assert_eq!(
        profile.display_name(),
        NAME,
        "the fixture carries the sentinel"
    );
    profile
}

fn assert_prints_no_text(printed: &str) {
    for text in [NAME, BIO, "SENTINEL"] {
        assert!(!printed.contains(text), "{printed}");
    }
}

#[test]
fn a_public_profile_prints_its_version_and_lengths_and_no_text() {
    let profile = shown();
    let printed = format!("{profile:?} {profile:#?}");
    assert_prints_no_text(&printed);
    assert!(printed.contains("version: 3"), "{printed}");
    assert!(
        printed.contains(&format!("display_name_len: {}", NAME.len())),
        "{printed}"
    );
    assert!(
        printed.contains(&format!("bio_len: {}", BIO.len())),
        "{printed}"
    );
}

#[test]
fn an_edit_prints_the_lengths_of_its_text_and_of_its_pictures_and_no_text() {
    let edit = ProfileEdit {
        display_name: NAME.to_owned(),
        bio: BIO.to_owned(),
        avatar: Some(ProfilePicture::from_webp(vec![0x5E; 40])),
        banner: None,
    };
    let printed = format!("{edit:?} {edit:#?}");
    assert_prints_no_text(&printed);
    assert!(printed.contains("len: 40"), "{printed}");
    assert!(
        !printed.contains("94"),
        "no picture byte (0x5E is 94): {printed}"
    );
}

#[test]
fn a_picture_prints_its_length_and_no_byte() {
    let picture = ProfilePicture::from_webp(vec![0xAB; 12]);
    let printed = format!("{picture:?}");
    assert!(printed.contains("len: 12"), "{printed}");
    assert!(
        !printed.contains("171") && !printed.contains("ab"),
        "{printed}"
    );
}

#[test]
fn an_own_profile_and_a_fetch_outcome_print_no_text_through_the_profile_inside() {
    let own = OwnProfile::new(shown(), true);
    let updated = ContactProfileFetch::Updated(shown());
    let printed = format!("{own:?} {updated:?} {:?}", PictureView::Dropped);
    assert_prints_no_text(&printed);
    assert!(printed.contains("published: true"), "{printed}");
}

#[test]
fn no_type_of_the_profile_has_display_or_serde() {
    assert!(implements!(ProfileEdit: Debug));
    assert!(implements!(PublicProfile: Debug));
    assert!(!implements!(ProfileEdit: Display));
    assert!(!implements!(ProfilePicture: Display));
    assert!(!implements!(PublicProfile: Display));
    assert!(!implements!(OwnProfile: Display));
    assert!(!implements!(ContactProfileFetch: Display));
    assert!(!implements!(PictureView: Display));
    assert!(!implements!(ProfileEdit: Serialize));
    assert!(!implements!(ProfilePicture: Serialize));
    assert!(!implements!(PublicProfile: Serialize));
    assert!(!implements!(OwnProfile: Serialize));
    assert!(!implements!(ContactProfileFetch: Serialize));
    assert!(!implements!(PictureView: Serialize));
}

#[test]
fn an_edit_takes_each_picture_into_its_own_slot_and_keeps_the_text() {
    let avatar = ProfilePicture::from_webp(webp(192, 192));
    let banner = ProfilePicture::from_webp(webp(768, 256));
    let edit = ProfileEdit::new(NAME, BIO)
        .with_avatar(avatar.clone())
        .with_banner(banner.clone());
    assert_eq!(edit.display_name, NAME);
    assert_eq!(edit.bio, BIO);
    assert_eq!(edit.avatar, Some(avatar));
    assert_eq!(edit.banner, Some(banner));
    let bare = ProfileEdit::new(NAME, BIO);
    assert_eq!((bare.avatar, bare.banner), (None, None));
}
