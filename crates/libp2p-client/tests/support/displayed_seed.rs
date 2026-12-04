// SPDX-License-Identifier: AGPL-3.0-only
//! The text that creating an identity shows, as the tests use it (spec
//! §3.13.3): 80 characters, per group of the seed its 4 characters and then
//! its check letter. Most tests need the 64 canonical characters of the seed
//! (what `Account::from_seed_bytes` takes) and the answer to the question
//! "retype group N"; this is the one place in the integration tests of this
//! crate that knows where they sit. The unit tests of `identity`
//! (`src/identity/tests.rs` of `pigeon-sdk`) and the CLI's notice fixture
//! (`crates/cli/tests/notice_support/mod.rs`) keep their own copy of the
//! split: a test crate cannot share a module with unit tests or with another
//! crate's tests, and the split is no public API of the SDK.

use pigeon_sdk::{Confirmation, ConfirmedIdentity, SEED_GROUP_LEN, begin_identity};

/// Characters of a group in the displayed text: its seed characters and its
/// check letter.
const DISPLAYED_GROUP_LEN: usize = SEED_GROUP_LEN + 1;

/// The two spellings of a seed that creating an identity makes.
pub struct SeedTexts {
    /// What the user saw: the 80 characters with the check letters.
    pub checked: String,
    /// The seed itself: the 64 canonical characters, without the letters.
    pub canonical: String,
}

impl SeedTexts {
    /// Splits the displayed text of a seed into its two spellings.
    pub fn of_displayed(checked: &str) -> Self {
        let canonical = checked
            .chars()
            .enumerate()
            .filter(|(index, _)| index % DISPLAYED_GROUP_LEN < SEED_GROUP_LEN)
            .map(|(_, character)| character)
            .collect();
        Self {
            checked: checked.to_owned(),
            canonical,
        }
    }
}

/// The 4 seed characters of group `group` (0-based) of the displayed text:
/// the answer to the confirmation question.
pub fn answer_for(checked: &str, group: usize) -> String {
    let start = group * DISPLAYED_GROUP_LEN;
    checked[start..start + SEED_GROUP_LEN].to_owned()
}

/// Shows a new seed once, answers the question with the asked group, and
/// returns the confirmed identity with the seed in both spellings.
pub fn confirm_new_identity() -> (Box<ConfirmedIdentity>, SeedTexts) {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, texts) = pending
        .expose_for_display(|text| (answer_for(text, group), SeedTexts::of_displayed(text)))
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    (confirmed, texts)
}

/// Shows a new seed once and returns it in both spellings, without confirming it.
pub fn new_seed_texts() -> SeedTexts {
    begin_identity()
        .unwrap()
        .expose_for_display(SeedTexts::of_displayed)
        .unwrap()
}
