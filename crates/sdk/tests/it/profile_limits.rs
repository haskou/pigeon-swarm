// SPDX-License-Identifier: AGPL-3.0-only
//! The limits of the public profile fields, read through `pigeon_sdk` alone: a front end shows
//! them under its fields and, by ADR 0004, depends on no `pigeon-proto` path for them.

use pigeon_sdk::{MAX_BIO_CHARS, MAX_DISPLAY_NAME_BYTES, ProfileEdit};

#[test]
fn the_limits_of_a_display_name_and_a_bio_are_read_through_the_sdk() {
    // The limits are the ones of the signed profile record (spec 3.10.3, ADR 0011 section
    // 2.6.4): the name counts UTF-8 bytes, the bio counts scalar values.
    assert_eq!(MAX_DISPLAY_NAME_BYTES, 128);
    assert_eq!(MAX_BIO_CHARS, 190);
}

/// `ProfileEdit::new` checks no limit and cuts nothing: the signed profile record of `pigeon-proto`
/// refuses a name or a bio above them when the profile is published.
#[test]
fn a_profile_edit_at_both_limits_keeps_its_text() {
    let name = "n".repeat(MAX_DISPLAY_NAME_BYTES);
    let bio = "b".repeat(MAX_BIO_CHARS);

    let edit = ProfileEdit::new(name.clone(), bio.clone());

    assert_eq!(edit.display_name, name);
    assert_eq!(edit.bio, bio);
}
