// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a confirmed seed in a given environment: the `_in` siblings
//! of [`ConfirmedIdentity::open_profile`] and
//! [`ConfirmedIdentity::open_profile_with_choice`] (holder SL-HOLD-DOUBLES,
//! rule K3). The default entries delegate here with
//! [`DraftEnvironment::for_open`]; a test file passes an environment at the
//! test cost of ADR 0002 section 2.3 (amendment 2026-11-10), which only a
//! `test-support` build of `pigeon-crypto` can name. Kept apart from
//! `identity.rs` to keep that file under the size limit.

use std::path::Path;

use pigeon_core::account::Account;

use super::{ConfirmedIdentity, DeviceIdentity};
use crate::profile::{FirstRunChoice, Profile, ProfileError, environment::DraftEnvironment};

impl ConfirmedIdentity {
    /// As [`ConfirmedIdentity::open_profile`], in `environment`: the profile
    /// keeps the Argon2id cost of `environment` for every read and write of its
    /// key files.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile`].
    pub fn open_profile_in(
        self,
        database_path: &Path,
        password: &[u8],
        environment: DraftEnvironment,
    ) -> Result<DeviceIdentity, ProfileError> {
        self.open_profile_with_choice_in(
            database_path,
            password,
            FirstRunChoice::FollowSelection,
            environment,
        )
    }

    /// As [`ConfirmedIdentity::open_profile_with_choice`], in `environment`
    /// with `choice` as its first-run choice: the profile keeps the Argon2id
    /// cost of `environment` for every read and write of its key files.
    ///
    /// # Errors
    /// As [`ConfirmedIdentity::open_profile_with_choice`].
    pub fn open_profile_with_choice_in(
        self,
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
        environment: DraftEnvironment,
    ) -> Result<DeviceIdentity, ProfileError> {
        let profile = Profile::open_or_create_with_seed_and_choice(
            database_path,
            password,
            &self.seed,
            choice,
            environment,
        )?;
        let registration_id = profile.device().registration_id();
        let account = Account::for_device(self.seed, profile.device_id(), registration_id);
        Ok(DeviceIdentity { account, profile })
    }
}
