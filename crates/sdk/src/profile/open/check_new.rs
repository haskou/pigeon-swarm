// SPDX-License-Identifier: AGPL-3.0-only
//! The check that a new profile can be created, which a client runs before it
//! shows a new seed. The checks themselves are `check_first_run` of
//! `pigeon_key_protection::plan`, which owns the selection they end with.

use std::path::Path;

use pigeon_key_protection::plan::check_first_run;

use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};

impl Profile {
    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file there and
    /// the password passes the set-time checks (ADR 0002 section 2.2). A client
    /// calls it before showing a new seed. It derives no key and asks the
    /// credential store only if it answers (ADR 0008 section 2.3 rule 3).
    ///
    /// # Errors
    /// `AlreadyExists`, `Password`, `Store`, `Protection`.
    pub fn check_new_in(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
    ) -> Result<(), ProfileError> {
        let environment = environment.environment();
        Ok(check_first_run(
            database_path,
            password,
            &environment.ports(),
            environment.first_run_choice(),
        )?)
    }
}
