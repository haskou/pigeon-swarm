// SPDX-License-Identifier: AGPL-3.0-only
//! The mark as a front end reads it, and the refusal when the keys are the known ones.

use std::path::PathBuf;

use tempfile::TempDir;

use super::*;
use crate::{
    identifiers::AccountId,
    test_support::{account::TestAccount, seed},
};

/// Two closed profiles: the one of account B, and the one of another account with its first
/// records kept.
struct Closed {
    folder: TempDir,
    other: &'static [u8; 64],
}

impl Closed {
    fn with(other: &'static [u8; 64]) -> Self {
        let closed = Self {
            folder: tempfile::tempdir().unwrap(),
            other,
        };
        let created = |database: PathBuf, seed| {
            let environment = ProfileEnvironment::for_open();
            let password = seed::PASSWORD.as_bytes();
            Profile::open_or_create_in(&database, password, seed, &environment).unwrap()
        };
        created(closed.viewer(), mothers::provisioning_b());
        TestAccount::of(other).keep_first_records(&created(closed.other(), other));
        closed
    }

    fn viewer(&self) -> PathBuf {
        self.folder.path().join("viewer.db")
    }

    fn other(&self) -> PathBuf {
        self.folder.path().join("other.db")
    }

    fn marked(&self) -> Result<(), Box<dyn Error>> {
        mark_contact_keys_changed(
            &self.viewer(),
            &self.other(),
            seed::PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open(),
            seed::mother_text(self.other),
        )
    }

    /// Whether the viewer holds the other account as a contact, and whether its keys are marked.
    fn held_and_changed(&self) -> (bool, bool) {
        let password = seed::PASSWORD.as_bytes();
        let environment = ProfileEnvironment::for_open();
        let viewer = Profile::open_existing_in(&self.viewer(), password, &environment).unwrap();
        let account = AccountId::from_crypto(TestAccount::of(self.other).account_id());
        (
            viewer.contact(&account).unwrap().is_some(),
            viewer.contact_trust(&account).unwrap().changed(),
        )
    }
}

#[test]
fn a_contact_whose_keys_changed_carries_the_mark_when_the_profile_opens_again() {
    let profiles = Closed::with(mothers::provisioning_a());
    assert_eq!(profiles.held_and_changed(), (false, false));
    profiles.marked().unwrap();
    assert_eq!(profiles.held_and_changed(), (true, true));
}

/// The function signs with the post-quantum key of account C. For account C itself that is no other
/// key: the profile takes the second document and marks nothing.
#[test]
fn the_keys_that_the_viewer_knows_are_an_error_and_leave_no_mark() {
    let profiles = Closed::with(mothers::provisioning_c());
    let error = profiles.marked().unwrap_err();
    assert_eq!(
        error.to_string(),
        "the keys are not marked as changed, refusal: None"
    );
    assert_eq!(profiles.held_and_changed(), (true, false));
}
