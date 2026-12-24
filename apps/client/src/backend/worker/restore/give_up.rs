// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a restore that can never be finished.
//!
//! Two calls of the library delete such a restore, each with a preview of its
//! own that deletes nothing:
//!
//! | Cause | What the deletion does |
//! |---|---|
//! | the list of the node proves that this device was removed | it signs and sends nothing |
//! | the node refuses the last step for good | it sends that step once more, and only after the same refusal it takes this device out of the account, and deletes once a list of the node shows that |
//!
//! The first one is asked for first: a key that is revoked already needs no exit
//! that signs. The account that was found stays held while the person is asked.
//! The typed password opens the profile once more before the account is used up,
//! so a password that is refused leaves the question as it was.
//!
//! After the deletion the folder is read, and "deleted" is the answer of the
//! folder and never of the call alone.

use pigeon_sdk::{
    AccountId, ProfileError, RecoveryCandidate, RecoveryError,
    port::DirectoryConnector,
    profile::ProfileRemoved,
    recovery::{GateResult, RemovalPreview, StuckExit},
};

use super::super::super::mapping;
use super::super::{RestoreHeld, Worker};
use crate::port::deletion::DeletionEnd;
use crate::port::first_run::{
    GiveUp, GiveUpCause, GiveUpFault, RemovedBecause, RestoreEnd, RestoreFailure, RestoreFault,
};
use crate::secret::SecretText;

/// A restore that can be given up, while the person is asked.
pub(in crate::backend::worker) struct Asked {
    /// The account that was found. It holds the seed.
    candidate: RecoveryCandidate,
    /// What the question says that goes. The deletion refuses a profile that
    /// holds more by then.
    preview: RemovalPreview,
    /// Which deletion it is.
    cause: GiveUpCause,
}

impl<D: DirectoryConnector> Worker<'_, D> {
    /// Holds what the answer of the person needs, and says what the question
    /// tells.
    pub(super) fn asks(
        &mut self,
        candidate: RecoveryCandidate,
        preview: RemovalPreview,
        cause: GiveUpCause,
    ) -> RestoreEnd {
        let contacts = u64::try_from(preview.stored_contacts()).unwrap_or(u64::MAX);
        self.custody.restore = RestoreHeld::Asked(Box::new(Asked {
            candidate,
            preview,
            cause,
        }));
        RestoreEnd::CanGiveUp(GiveUp { cause, contacts })
    }

    /// Asks the library whether the restore in the folder can be given up for
    /// `wanted`, for the account that was found. No node is asked.
    ///
    /// A person who came for the removal is asked about nothing else: the node can
    /// hide that proof, and a publication in progress alone does not say that a node
    /// refused it.
    pub(in crate::backend::worker) fn ask_to_give_up(
        &mut self,
        wanted: GiveUpCause,
    ) -> Result<RestoreEnd, RestoreFailure> {
        let held = std::mem::take(&mut self.custody.restore);
        let (RestoreHeld::Found(candidate), Some(password)) =
            (held, self.custody.password.as_ref())
        else {
            return Err(self.failure(RestoreFault::Unclassified));
        };
        // What refuses both looks is told by the second one.
        let causes: &[GiveUpCause] = match wanted {
            GiveUpCause::DeviceRemoved => &[GiveUpCause::DeviceRemoved],
            GiveUpCause::Stuck => &[GiveUpCause::DeviceRemoved, GiveUpCause::Stuck],
        };
        let mut refused = None;
        for &cause in causes {
            match self.preview(&candidate, cause, password) {
                Ok(preview) => return Ok(self.asks(*candidate, preview, cause)),
                Err(error) => refused = Some(error),
            }
        }
        let (node, own) = subject(&candidate);
        match refused {
            Some(error) => self.after_an_error(&error, node, own),
            None => Err(self.failure(RestoreFault::Unclassified)),
        }
    }

    /// What the deletion for `cause` would remove, read under `password`.
    fn preview(
        &self,
        candidate: &RecoveryCandidate,
        cause: GiveUpCause,
        password: &SecretText,
    ) -> Result<RemovalPreview, RecoveryError> {
        let password = password.as_bytes();
        match cause {
            GiveUpCause::DeviceRemoved => {
                candidate.preview_removed_device(&self.database, password)
            }
            GiveUpCause::Stuck => candidate.preview_stuck_publication(&self.database, password),
        }
    }

    /// Gives up the restore the person was asked about, once `password` opens
    /// it. Without a question nothing is asked and nothing is deleted.
    ///
    /// `None` is a call that the end of the backend cut: the next unlock finds
    /// what is in the folder, as after a crash.
    pub(in crate::backend::worker) fn give_up(
        &mut self,
        password: &SecretText,
    ) -> Option<Result<RestoreEnd, GiveUpFault>> {
        let RestoreHeld::Asked(asked) = std::mem::take(&mut self.custody.restore) else {
            let failure = self.failure(RestoreFault::Unclassified);
            return Some(Err(GiveUpFault::Failed(failure)));
        };
        let (node, own) = subject(&asked.candidate);
        if let Err(error) = self.preview(&asked.candidate, asked.cause, password) {
            if let Some(fault) = mapping::password_not_confirmed(&error) {
                self.custody.restore = RestoreHeld::Asked(asked);
                return Some(Err(GiveUpFault::Refused(fault)));
            }
            return Some(self.not_given_up(&error, node, own));
        }
        let Asked {
            candidate,
            preview,
            cause,
        } = *asked;
        let gate = GateResult::PasswordVerified;
        let (database, typed) = (&self.database, password.as_bytes());
        match cause {
            GiveUpCause::DeviceRemoved => {
                let removed =
                    candidate.delete_removed_device_profile(database, typed, gate, preview);
                Some(self.deleted(removed, node, own))
            }
            GiveUpCause::Stuck => {
                self.reach.connector.type_node(&node);
                let call = candidate.give_up_stuck_publication(
                    &self.reach.directories,
                    database,
                    typed,
                    gate,
                    preview,
                    self.reach.clock.as_ref(),
                );
                Some(match self.runtime.block_on(self.reach.gone.or(call))? {
                    Ok(StuckExit::Removed(_)) => self.nothing_of_it(RemovedBecause::GivenUp),
                    // The node took the last step: the folder says that the
                    // account is whole.
                    Ok(StuckExit::Resumed) => self
                        .what_is_left(RestoreFault::Unclassified, node, own)
                        .map_err(GiveUpFault::Failed),
                    Err(error) => self.not_given_up(&error, node, own),
                })
            }
        }
    }

    /// How the deletion for a device that was removed ended.
    fn deleted(
        &mut self,
        removed: Result<ProfileRemoved, RecoveryError>,
        node: String,
        own: AccountId,
    ) -> Result<RestoreEnd, GiveUpFault> {
        match removed {
            Ok(removed) => match mapping::left_of(removed) {
                None => self.nothing_of_it(RemovedBecause::Deleted),
                Some(left) => Err(self.stopped_at(DeletionEnd::Left(left))),
            },
            // The same password opened the profile a moment ago: unless another
            // window took it since, a file could not be removed.
            Err(RecoveryError::Profile(error)) if !matches!(error, ProfileError::AlreadyOpen) => {
                Err(self.stopped_at(DeletionEnd::NotFinished))
            }
            Err(error) => self.not_given_up(&error, node, own),
        }
    }

    /// The end of a deletion that says that all is gone, for `because`.
    fn nothing_of_it(&mut self, because: RemovedBecause) -> Result<RestoreEnd, GiveUpFault> {
        self.gone(because)
            .map_err(|_| self.stopped_at(DeletionEnd::NotFinished))
    }

    /// A deletion that did not take everything: the restore cannot go on, so
    /// nothing is held for it.
    fn stopped_at(&mut self, end: DeletionEnd) -> GiveUpFault {
        self.forget_the_stopped_restore();
        GiveUpFault::Ended(end)
    }

    /// The restore is kept after `error`, or the folder says otherwise.
    fn not_given_up(
        &mut self,
        error: &RecoveryError,
        node: String,
        own: AccountId,
    ) -> Result<RestoreEnd, GiveUpFault> {
        self.after_an_error(error, node, own)
            .map_err(GiveUpFault::Failed)
    }
}

/// The node `candidate` was found on, and its account.
pub(super) fn subject(candidate: &RecoveryCandidate) -> (String, AccountId) {
    (candidate.node_address().to_owned(), candidate.account_id())
}
