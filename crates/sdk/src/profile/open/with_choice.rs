// SPDX-License-Identifier: AGPL-3.0-only
//! The creation entries that carry the caller's first-run choice (ADR 0008
//! section 2.3 rule 3): the key files of a new profile are written at the tier
//! the selection and the choice give (`key_protection`).

use std::path::Path;

use pigeon_crypto::seed::Seed;
use pigeon_store::key_files::PlatformFiles;

use crate::profile::{
    Profile, ProfileError, environment::DraftEnvironment, key_protection::FirstRunChoice,
};

impl Profile {
    /// As [`Profile::open_or_create`], with the caller's first-run choice for a
    /// new profile (ADR 0008 section 2.3 rule 3): with
    /// [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`], a T1 set-up that the
    /// OS credential store cannot serve now, and that wrote nothing but the
    /// record of its attempt, creates a T2 profile instead. An existing profile
    /// opens as with [`Profile::open_or_create`]: the choice is not read.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`]; with [`FirstRunChoice::FollowSelection`]
    /// also [`ProfileError::KeyStoreSetUp`] and [`ProfileError::Protection`]
    /// with a temporary factor error ([`ProfileError::key_store_class`]).
    pub fn open_or_create_with_choice(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        choice: FirstRunChoice,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): the creation entry parses the seed its caller typed or confirmed, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_or_create_with_seed_and_choice(
            database_path,
            password,
            &seed,
            choice,
            DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create_with_choice`], for a seed that is already
    /// parsed, in `environment` with `choice` as its first-run choice: the
    /// profile keeps the Argon2id cost of `environment`.
    pub(crate) fn open_or_create_with_seed_and_choice(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        choice: FirstRunChoice,
        environment: DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        Self::open_in(
            database_path,
            password,
            seed,
            &PlatformFiles,
            environment.with_first_run_choice(choice).environment(),
        )
    }
}
