// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's linking against a scripted node and a clock moved by hand:
//! the tests that need a clock double and no real node (ADR 0004 section 12,
//! decision 6). They run on the public API of the crate.
//!
//! The devices, the scripted node and the sealed provisionings are the ones
//! the unit tests of the library use: this module compiles the same three
//! files of `src/linking/wire/tests/` (one source, no copy). What differs between
//! the two builds is the pair `sdk` (the crate under its public name) and
//! `seam` (the signers and the profile, which the integration tests take from
//! `tests/support`).

#![expect(
    dead_code,
    reason = "the fixtures are shared with the unit tests of the library, which use ones these tests do not"
)]

mod clock;

/// The public paths of the crate, as the shared fixtures name them.
use pigeon_sdk as sdk;

#[path = "../../../../sdk/src/linking/wire/tests/accounts.rs"]
mod accounts;
#[path = "../../../../sdk/src/linking/wire/tests/scripted_node.rs"]
mod scripted_node;
#[path = "../../../../sdk/src/linking/wire/tests/sealing.rs"]
mod sealing;

pub(crate) use self::{accounts::*, scripted_node::*};

/// What the shared fixtures take from their host: the signers the integration
/// tests keep in one reviewed place, and a profile at the test cost of ADR
/// 0002 section 2.3.
mod seam {
    use pigeon_sdk::profile::Profile;

    pub(super) use crate::support::{first_records, signed_device_list};

    /// A real profile of the account of `seed_text`, derived at the test cost.
    /// Its password is [`crate::support::CONFIRMATION_PASSWORD`].
    pub(super) fn open_profile(seed_text: &[u8; 64]) -> (tempfile::TempDir, Profile) {
        let (directory, profile, _authorization) =
            crate::support::confirmed_profile_for_seed(seed_text);
        (directory, profile)
    }
}
