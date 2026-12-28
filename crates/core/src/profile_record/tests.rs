// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the own profile and of a contact's, with real signatures and the real picture
//! check.

use pigeon_crypto::{
    dual_signature::dual_sign,
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner,
        profile::{ProfileContent, VerifiedProfile},
    },
    registration_id::RegistrationId,
    work_count,
};
use pigeon_image::webp::ReceivedWebpError;
use pigeon_proto::identity_records::{
    Extension, IdentityRecordFields, ImageFormat, Profile, RecordExtras, RecordSignature, Signed,
    Thumbnail,
};

use super::*;
use crate::account::Account;

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

fn account(seed: &[u8; 64]) -> Account {
    Account::from_seed_bytes(seed, RegistrationId::generate()).expect("canonical seed")
}

/// A simple lossy WebP whose key frame header claims `width` x `height`: the smallest file the
/// picture check accepts.
fn webp(width: u16, height: u16) -> Vec<u8> {
    let mut payload = vec![0x10, 0, 0, 0x9d, 0x01, 0x2a];
    payload.extend_from_slice(&width.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&u32::try_from(4 + 8 + payload.len()).unwrap().to_le_bytes());
    file.extend_from_slice(b"WEBPVP8 ");
    file.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    file.extend_from_slice(&payload);
    file
}

/// An extended WebP that carries an `EXIF` chunk: camera metadata the writer must never sign.
fn webp_with_exif() -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    body.extend_from_slice(b"VP8X");
    body.extend_from_slice(&10_u32.to_le_bytes());
    body.extend_from_slice(&[0x08, 0, 0, 0, 191, 0, 0, 191, 0, 0]);
    body.extend_from_slice(b"EXIF");
    body.extend_from_slice(&2_u32.to_le_bytes());
    body.extend_from_slice(&[0, 0]);
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    file.extend_from_slice(&body);
    file
}

fn thumbnail(width: u16, height: u16, image: Vec<u8>) -> Thumbnail {
    Thumbnail {
        format: ImageFormat::Webp,
        width,
        height,
        image,
    }
}

fn avatar(image: Vec<u8>) -> Thumbnail {
    thumbnail(192, 192, image)
}

fn banner(image: Vec<u8>) -> Thumbnail {
    thumbnail(768, 256, image)
}

fn content(name: &str, bio: &str) -> ProfileContent {
    ProfileContent {
        display_name: name.to_owned(),
        bio: bio.to_owned(),
        ..ProfileContent::default()
    }
}

fn verified(account: &Account, signed: &SignedProfile) -> VerifiedProfile {
    VerifiedProfile::verify(signed.bytes(), account.keys().unwrap(), None).expect("verifies")
}

/// A profile of `account` with an unknown capability and an unknown non-critical extension, as a
/// newer device would have published it.
fn profile_with_extras(account: &Account, version: u64) -> Vec<u8> {
    let fields = Profile {
        account_id: *account.keys().unwrap().account_id().as_bytes(),
        version,
        display_name: "Alice".to_owned(),
        bio: String::new(),
        avatar_thumbnail: None,
        banner_thumbnail: None,
        avatar_original: None,
        banner_original: None,
        extras: RecordExtras::new(
            vec![41],
            vec![Extension::new(9, false, b"unknown".to_vec()).unwrap()],
        )
        .unwrap(),
    };
    sign_fields(account, fields)
}

/// `fields` signed by `signer_account` with both keys, whatever account the fields name.
fn sign_fields(signer_account: &Account, fields: Profile) -> Vec<u8> {
    let message = fields.signed_message().unwrap();
    let signature = dual_sign(
        &signer_account.identity().unwrap(),
        &signer_account.identity_pq().unwrap(),
        Profile::DOMAIN,
        &message[Profile::DOMAIN.as_bytes().len()..],
    )
    .unwrap();
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .unwrap()
}

fn keys(account: &Account) -> AccountKeys {
    account.keys().unwrap().clone()
}

// ------------------------------------------------------------ the writer

#[test]
fn the_first_profile_is_signed_at_the_first_version_and_verifies() {
    let alice = account(SEED);
    let signed = sign_own_profile(&alice, None, content("Alice", "Hello")).unwrap();
    assert_eq!(signed.version(), crate::registration::FIRST_VERSION);
    let profile = verified(&alice, &signed);
    assert_eq!(profile.version(), 1);
    assert_eq!(profile.content().display_name, "Alice");
    assert_eq!(profile.content().bio, "Hello");
}

#[test]
fn the_next_profile_is_the_held_version_plus_one() {
    let alice = account(SEED);
    let first = sign_own_profile(&alice, None, content("Alice", "")).unwrap();
    let held = verified(&alice, &first);
    let second = sign_own_profile(&alice, Some(&held), content("Alice", "Hello")).unwrap();
    assert_eq!(second.version(), 2);
    assert_eq!(verified(&alice, &second).version(), 2);
}

#[test]
fn a_held_profile_at_the_last_version_leaves_no_next_one() {
    let alice = account(SEED);
    let held_bytes = sign_fields(
        &alice,
        Profile {
            version: u64::MAX,
            ..Profile {
                account_id: *keys(&alice).account_id().as_bytes(),
                version: 1,
                display_name: String::new(),
                bio: String::new(),
                avatar_thumbnail: None,
                banner_thumbnail: None,
                avatar_original: None,
                banner_original: None,
                extras: RecordExtras::empty(),
            }
        },
    );
    let held = VerifiedProfile::verify(&held_bytes, &keys(&alice), None).unwrap();
    assert_eq!(
        sign_own_profile(&alice, Some(&held), content("Alice", "")).unwrap_err(),
        ProfileRecordError::Record(RecordError::VersionExhausted)
    );
}

#[test]
fn unknown_extras_of_the_held_profile_are_carried_into_the_next_one() {
    let alice = account(SEED);
    let held_bytes = profile_with_extras(&alice, 4);
    let held = VerifiedProfile::verify(&held_bytes, &keys(&alice), None).unwrap();
    let next = sign_own_profile(&alice, Some(&held), content("Alice", "new")).unwrap();
    let profile = verified(&alice, &next);
    assert_eq!(profile.version(), 5);
    assert_eq!(profile.extras(), held.extras());
    assert_eq!(profile.extras().capabilities(), &[41]);
    assert_eq!(profile.extras().extensions()[0].value(), b"unknown");
}

#[test]
fn a_held_profile_of_another_account_is_refused() {
    let alice = account(SEED);
    let mallory = account(OTHER_SEED);
    let foreign = sign_own_profile(&mallory, None, content("Mallory", "")).unwrap();
    let held = verified(&mallory, &foreign);
    assert_eq!(
        sign_own_profile(&alice, Some(&held), content("Alice", "")).unwrap_err(),
        ProfileRecordError::Record(RecordError::WrongAccount)
    );
}

#[test]
fn both_thumbnails_of_the_right_size_are_signed() {
    let alice = account(SEED);
    let edit = ProfileContent {
        avatar_thumbnail: Some(avatar(webp(192, 192))),
        banner_thumbnail: Some(banner(webp(768, 256))),
        ..content("Alice", "")
    };
    let signed = sign_own_profile(&alice, None, edit.clone()).unwrap();
    assert_eq!(verified(&alice, &signed).content(), &edit);
}

#[test]
fn a_slot_declares_the_exact_size_of_its_thumbnail() {
    assert_eq!(
        PictureSlot::Avatar.thumbnail(vec![1, 2]),
        avatar(vec![1, 2])
    );
    assert_eq!(PictureSlot::Banner.thumbnail(vec![3]), banner(vec![3]));
}

#[test]
fn a_thumbnail_with_an_exif_chunk_is_refused_in_its_slot_and_nothing_is_signed() {
    let alice = account(SEED);
    let refusal = |slot, edit| {
        let error = sign_own_profile(&alice, None, edit).unwrap_err();
        assert!(
            matches!(error, ProfileRecordError::Picture { slot: found, .. } if found == slot),
            "{error:?}"
        );
    };
    refusal(
        PictureSlot::Avatar,
        ProfileContent {
            avatar_thumbnail: Some(avatar(webp_with_exif())),
            ..content("Alice", "")
        },
    );
    refusal(
        PictureSlot::Banner,
        ProfileContent {
            avatar_thumbnail: Some(avatar(webp(192, 192))),
            banner_thumbnail: Some(banner(webp_with_exif())),
            ..content("Alice", "")
        },
    );
}

#[test]
fn a_thumbnail_of_another_size_than_its_slot_is_refused() {
    let alice = account(SEED);
    let edit = ProfileContent {
        avatar_thumbnail: Some(avatar(webp(191, 192))),
        ..content("Alice", "")
    };
    assert_eq!(
        sign_own_profile(&alice, None, edit).unwrap_err(),
        ProfileRecordError::Picture {
            slot: PictureSlot::Avatar,
            source: ReceivedWebpError::DimensionsOutsideRole {
                width: 191,
                height: 192
            }
        }
    );
}

#[test]
fn text_over_a_cap_or_with_a_control_character_is_refused_before_a_signature() {
    let alice = account(SEED);
    work_count::reset();
    for edit in [
        content(
            "Alice",
            &"b".repeat(pigeon_proto::identity_records::MAX_BIO_BYTES + 1),
        ),
        content("Alice", "esc\u{1b}[2J"),
        content("line\nbreak", ""),
    ] {
        assert!(matches!(
            sign_own_profile(&alice, None, edit),
            Err(ProfileRecordError::Record(RecordError::Encoding(_)))
        ));
    }
    assert_eq!(work_count::take().post_quantum_signature_checks, 0);
}

// ------------------------------------------------------------ the reader

/// A contact `bob` and a profile of it at `version`.
fn served(bob: &Account, version: u64, bio: &str) -> Vec<u8> {
    let signer_identity = bob.identity().unwrap();
    let signer_pq = bob.identity_pq().unwrap();
    let signer = RecordSigner::new(&signer_identity, &signer_pq).unwrap();
    signer.profile(version, content("Bob", bio), None).unwrap()
}

#[test]
fn a_newer_profile_of_the_contact_is_returned_verified() {
    let bob = account(OTHER_SEED);
    let bytes = served(&bob, 1, "bio");
    let verdict = read_contact_profile(&bytes, &keys(&bob), None).unwrap();
    let ContactProfileVerdict::Newer(profile) = verdict else {
        panic!("expected a newer profile");
    };
    assert_eq!(profile.version(), 1);
    assert_eq!(profile.content().bio, "bio");
}

#[test]
fn held_bytes_are_verified_again_for_the_contact_and_refused_for_another_key() {
    let bob = account(OTHER_SEED);
    let bytes = served(&bob, 4, "held bio");
    let shown = verify_held_profile(&bytes, &keys(&bob)).unwrap();
    assert_eq!(
        (shown.version(), shown.content().bio.as_str()),
        (4, "held bio")
    );
    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(verify_held_profile(&flipped, &keys(&bob)).is_err());
    assert_eq!(
        verify_held_profile(&bytes, &keys(&account(SEED))),
        Err(ProfileRecordError::Record(RecordError::WrongAccount))
    );
}

#[test]
fn the_held_bytes_again_change_nothing_and_run_no_signature() {
    let bob = account(OTHER_SEED);
    let bytes = served(&bob, 3, "bio");
    work_count::reset();
    let held = HeldProfileBytes {
        version: 3,
        bytes: &bytes,
    };
    assert_eq!(
        read_contact_profile(&bytes, &keys(&bob), Some(held)),
        Ok(ContactProfileVerdict::Unchanged)
    );
    let work = work_count::take();
    assert_eq!(
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks
        ),
        (0, 0)
    );
}

#[test]
fn the_record_of_another_account_is_refused_with_no_signature_run() {
    let bob = account(OTHER_SEED);
    let alice = account(SEED);
    let alices_profile = served(&alice, 1, "");
    work_count::reset();
    assert_eq!(
        read_contact_profile(&alices_profile, &keys(&bob), None),
        Err(ProfileRecordError::Record(RecordError::WrongAccount))
    );
    let work = work_count::take();
    assert_eq!(
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks
        ),
        (0, 0)
    );
}

#[test]
fn a_version_at_or_below_the_held_one_is_refused_with_no_signature_run() {
    let bob = account(OTHER_SEED);
    let held_bytes = served(&bob, 4, "held");
    let other_bytes_at_equal = served(&bob, 4, "other");
    let older = served(&bob, 3, "older");
    let held = HeldProfileBytes {
        version: 4,
        bytes: &held_bytes,
    };
    work_count::reset();
    for (received, version) in [(&other_bytes_at_equal, 4), (&older, 3)] {
        assert_eq!(
            read_contact_profile(received, &keys(&bob), Some(held)),
            Err(ProfileRecordError::Record(RecordError::NotNewer {
                received: version,
                known: 4
            }))
        );
    }
    let work = work_count::take();
    assert_eq!(
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks
        ),
        (0, 0)
    );
}

#[test]
fn the_record_rules_run_before_any_signature() {
    let bob = account(OTHER_SEED);
    let mut escape = served(&bob, 1, "abc");
    // The bio is the last field of the record: swap its middle byte for ESC.
    let bio_at = escape.len() - 2;
    assert_eq!(escape[bio_at], b'b');
    escape[bio_at] = 0x1b;
    work_count::reset();
    assert_eq!(
        read_contact_profile(&escape, &keys(&bob), None),
        Err(ProfileRecordError::Record(RecordError::Encoding(
            pigeon_proto::identity_records::RecordEncodingError::ForbiddenCharacter {
                field: pigeon_proto::identity_records::RecordField::Bio
            }
        )))
    );
    let work = work_count::take();
    assert_eq!(
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks
        ),
        (0, 0)
    );
}

// ------------------------------------------------------------ the pictures

#[test]
fn each_received_thumbnail_is_shown_dropped_or_absent_on_its_own() {
    let shown = webp(192, 192);
    let content = ProfileContent {
        avatar_thumbnail: Some(avatar(shown.clone())),
        banner_thumbnail: Some(banner(webp_with_exif())),
        ..ProfileContent::default()
    };
    let pictures = check_received_pictures(&content);
    let ReceivedPicture::Shown(avatar) = pictures.avatar else {
        panic!("the avatar is shown");
    };
    assert_eq!(avatar.webp(), shown);
    assert!(matches!(pictures.banner, ReceivedPicture::Dropped(_)));
    let none = check_received_pictures(&ProfileContent::default());
    assert_eq!(
        (none.avatar, none.banner),
        (ReceivedPicture::Absent, ReceivedPicture::Absent)
    );
}

#[test]
fn a_checked_picture_prints_its_length_and_never_its_bytes() {
    let content = ProfileContent {
        avatar_thumbnail: Some(avatar(webp(192, 192))),
        ..ProfileContent::default()
    };
    let printed = format!("{:?}", check_received_pictures(&content));
    assert!(printed.contains("len: 30"), "{printed}");
    assert!(!printed.contains("82, 73"), "{printed}"); // "RI" of the RIFF header
}

#[test]
fn a_signed_profile_prints_its_version_and_length_and_never_its_bytes() {
    let alice = account(SEED);
    let signed = sign_own_profile(&alice, None, content("Alice", "Hello")).unwrap();
    let printed = format!("{signed:?}");
    assert!(printed.starts_with("SignedProfile"), "{printed}");
    assert!(printed.contains("version: 1"), "{printed}");
    assert!(
        printed.contains(&format!("len: {}", signed.bytes().len())),
        "{printed}"
    );
    assert!(!printed.contains("Alice"), "{printed}");
}

#[test]
fn a_slot_names_itself_for_a_refusal_message() {
    assert_eq!(PictureSlot::Avatar.to_string(), "avatar");
    assert_eq!(PictureSlot::Banner.to_string(), "banner");
}

#[test]
fn held_profile_bytes_print_the_version_and_length_and_never_the_record() {
    let bob = account(OTHER_SEED);
    let bytes = served(&bob, 2, "SENTINEL-BIO");
    let held = HeldProfileBytes {
        version: 2,
        bytes: &bytes,
    };
    let printed = format!("{held:?}");
    assert!(printed.contains("version: 2"), "{printed}");
    assert!(
        printed.contains(&format!("len: {}", bytes.len())),
        "{printed}"
    );
    // "SENT" of the bio in decimal byte values, as a derived `Debug` would print the record.
    assert!(!printed.contains("83, 69, 78, 84"), "{printed}");
}
