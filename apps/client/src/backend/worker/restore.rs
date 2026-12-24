// SPDX-License-Identifier: AGPL-3.0-only
//! The restore of an account from its recovery seed.
//!
//! One command ends every restore. In a folder with no account it makes the
//! profile, adds this device to the account and publishes its keys. In a folder
//! where a restore stopped, it makes the call the last open of the profile
//! named ([`NextCall`]). The account that was found is used up by each of them.
//!
//! After an error the folder is read, and the error is not asked what is left:
//!
//! | The folder | What the answer says |
//! |---|---|
//! | got an account of somebody else in the meantime | nothing is left of this restore; that account is not opened |
//! | holds no profile | nothing is left |
//! | holds a profile that opens as a confirmed account, the one of the seed | the restore is complete |
//! | holds a profile whose restore stopped | it is kept, and the open says which call is next |
//! | cannot be read, or holds anything else | it is kept |
//!
//! The kept password stays through every other failure, so the restore can go
//! on without it being typed again.
//!
//! Before a stopped restore goes on, the list of the node is read for the proof
//! that this device was removed. Then nothing goes on: the person is asked, and
//! what follows is in [`give_up`].

use pigeon_sdk::{
    AccountId, MAX_ONE_TIME_PREKEYS_PER_PUBLISH, Profile, RecoveryCandidate, RecoveryError,
    port::DirectoryConnector,
    profile::StoredProfile,
    recovery::{Finish, GateResult, Removal},
};

use super::super::mapping;
use super::super::opening::{self, Found, NextCall, NotOpened};
use super::{RestoreHeld, Worker, base_environment};
use crate::port::first_run::{
    GiveUpCause, LeftBehind, RemovedBecause, RestoreEnd, RestoreFailure, RestoreFault, Tier,
};

pub(super) mod give_up;

impl<D: DirectoryConnector> Worker<'_, D> {
    /// Restores the account that was found. Without one, or without a password,
    /// nothing is asked and nothing is written.
    ///
    /// `None` is a restore that the end of the backend cut. Nothing is read
    /// afterwards: the next unlock finds what is in the folder, as after a crash.
    /// The key is derived before the first wait, and that is not cut.
    pub(super) fn restore(&mut self) -> Option<Result<RestoreEnd, RestoreFailure>> {
        let held = std::mem::take(&mut self.custody.restore);
        let (RestoreHeld::Found(candidate), Some(password)) =
            (held, self.custody.password.as_ref())
        else {
            return Some(Err(self.failure(RestoreFault::Unclassified)));
        };
        // A refusal of this look is no answer: the call that is next gives the
        // one there is. It holds also where this copy of the profile does not
        // know that it was listed, and there the next call is `finish`.
        if self.custody.stopped.is_some()
            && let Ok(preview) =
                candidate.preview_removed_device(&self.database, password.as_bytes())
        {
            return Some(Ok(self.asks(
                *candidate,
                preview,
                GiveUpCause::DeviceRemoved,
            )));
        }
        let (node, own) = give_up::subject(&candidate);
        self.reach.connector.type_node(&node);
        let call = self.call_the_library(*candidate, password.as_bytes());
        let ended = self.runtime.block_on(self.reach.gone.or(call))?;
        Some(match ended {
            Ok(Finish::Recovered(recovered)) => {
                let tier = mapping::tier(recovered.identity.key_protection().level());
                self.custody.identity = Some(recovered.identity);
                Ok(self.restored(node, tier))
            }
            Ok(Finish::Removed(removal)) => self.removed(removal),
            Err(error) => self.after_an_error(&error, node, own),
        })
    }

    /// The call that ends the restore in this folder. The gate of `finish` is the
    /// password the person typed in this run: the profile was opened or made with
    /// it.
    async fn call_the_library(
        &self,
        candidate: RecoveryCandidate,
        password: &[u8],
    ) -> Result<Finish, RecoveryError> {
        let (directories, database) = (&self.reach.directories, &self.database);
        let clock = self.reach.clock.as_ref();
        let prekeys = MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
        let recovered = match self.custody.stopped {
            None => {
                candidate
                    .activate(directories, database, password, prekeys, clock)
                    .await?
            }
            Some(NextCall::Resume) => {
                candidate
                    .resume(directories, database, password, prekeys, clock)
                    .await?
            }
            Some(NextCall::Finish) => {
                let gate = GateResult::PasswordVerified;
                return candidate
                    .finish(directories, database, password, gate, prekeys, clock)
                    .await;
            }
        };
        Ok(Finish::Recovered(Box::new(recovered)))
    }

    /// The account is on this device, listed and published on `node`.
    fn restored(&mut self, node: String, tier: Tier) -> RestoreEnd {
        self.custody.stopped = None;
        self.custody.node = Some(node);
        RestoreEnd::Restored(tier)
    }

    /// The library removed the restore that had stopped.
    fn removed(&mut self, removal: Removal) -> Result<RestoreEnd, RestoreFailure> {
        self.gone(mapping::removed_because(removal))
    }

    /// The end of a removal of the restore that had stopped, for `because`. A
    /// folder that still holds something of it is not called empty.
    fn gone(&mut self, because: RemovedBecause) -> Result<RestoreEnd, RestoreFailure> {
        let failure = self.failure(RestoreFault::Unclassified);
        match failure.left {
            LeftBehind::Nothing => {
                self.custody.stopped = None;
                Ok(RestoreEnd::Removed(because))
            }
            LeftBehind::Kept => Err(failure),
        }
    }

    /// Reads the folder after `error` of a restore of the account `own` at
    /// `node`.
    fn after_an_error(
        &mut self,
        error: &RecoveryError,
        node: String,
        own: AccountId,
    ) -> Result<RestoreEnd, RestoreFailure> {
        let fault = mapping::restore_fault(error, self.reach.clock.now());
        self.what_is_left(fault, node, own)
    }

    /// Reads the folder after a call that ended in `fault`, or in nothing it can
    /// say of the folder, for the account `own` at `node`.
    fn what_is_left(
        &mut self,
        fault: RestoreFault,
        node: String,
        own: AccountId,
    ) -> Result<RestoreEnd, RestoreFailure> {
        if fault == RestoreFault::ProfileExists {
            // The creation is exclusive: that profile is not of this restore.
            // The password goes, so no later call opens it.
            self.custody.password = None;
            return Err(RestoreFailure {
                fault,
                left: LeftBehind::Nothing,
            });
        }
        let failure = self.failure(fault);
        if failure.left == LeftBehind::Nothing {
            self.custody.stopped = None;
            return Err(failure);
        }
        match self.open_again() {
            Some(Ok(Found::Confirmed(profile))) if opening::account_of(&profile) == Some(own) => {
                let tier = mapping::tier(profile.protection().level());
                self.custody.confirmed_late = Some(profile);
                Ok(self.restored(node, tier))
            }
            Some(Err(NotOpened::RestoreStopped(next))) => {
                self.custody.stopped = Some(next);
                Err(failure)
            }
            Some(
                Ok(Found::Confirmed(_) | Found::Unfinished { .. })
                | Err(NotOpened::Refused(_) | NotOpened::NodeNotReadable),
            )
            | None => {
                // The next try says it if the other call is the right one.
                self.custody.stopped.get_or_insert(NextCall::Finish);
                Err(failure)
            }
        }
    }

    /// Opens the profile in the folder with the kept password; `None` without
    /// one.
    fn open_again(&self) -> Option<Result<Found, NotOpened>> {
        let password = self.custody.password.as_ref()?;
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        Some(opening::open(&self.database, password, &environment, None))
    }

    /// The failure for `fault`, with what the folder holds now.
    fn failure(&self, fault: RestoreFault) -> RestoreFailure {
        let environment = base_environment(self.environment_maker, self.unlock_budget);
        let left = match Profile::stored_in(&self.database, &environment) {
            Ok(StoredProfile::Nothing) => LeftBehind::Nothing,
            Ok(
                StoredProfile::Profile
                | StoredProfile::KeyFileWithoutDatabase
                | StoredProfile::UnusableKeyFile,
            )
            | Err(_) => LeftBehind::Kept,
        };
        RestoreFailure { fault, left }
    }

    /// Forgets a restore that stopped, and the password kept for it.
    pub(super) fn forget_the_stopped_restore(&mut self) {
        if self.custody.stopped.take().is_some() {
            self.custody.password = None;
        }
    }
}
