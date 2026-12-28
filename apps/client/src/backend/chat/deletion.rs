// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that deletes the profile of a removed device.
//!
//! The account library does all of it: it checks the password with the profile
//! open, closes the session and removes the files under the lock it holds. The
//! client gives no path and touches no file.
//!
//! "Nothing was deleted" comes only from the answers that the library names so.
//! Every other error, also one that this client does not know, may have come
//! after the first file went.

use pigeon_sdk::{GatePassword, HandleError, OwnExitError};

use super::super::mapping::unlock_fault;
use super::session::SharedState;
use super::thread::shut_down;
use crate::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal, LeftBehind};
use crate::port::first_run::UnlockFault;
use crate::secret::SecretText;

/// The answer of the port for `ended`.
fn answer_of(ended: Result<(), HandleError>) -> Result<(), DeletionFault> {
    let refused = |refusal| Err(DeletionFault::Refused(refusal));
    match ended {
        Ok(()) => Ok(()),
        Err(HandleError::Gate(error)) => refused(DeletionRefusal::Password(unlock_fault(&error))),
        Err(HandleError::LinkingSendRunning) => refused(DeletionRefusal::Sending),
        Err(HandleError::Busy) => refused(DeletionRefusal::Password(UnlockFault::Busy)),
        Err(HandleError::Deletion(error)) => Err(DeletionFault::Ended(end_of(&error))),
        Err(_) => Err(DeletionFault::Ended(DeletionEnd::NotFinished)),
    }
}

/// How a deletion that closed the account ended.
const fn end_of(error: &OwnExitError) -> DeletionEnd {
    match error {
        OwnExitError::KeyStoreNotReady => DeletionEnd::KeyStoreAway,
        OwnExitError::Refused(_) | OwnExitError::Revocation(_) | OwnExitError::Profile(_) => {
            DeletionEnd::NotStarted
        }
        OwnExitError::KeyStoreItemKept => DeletionEnd::Left(LeftBehind::KeyStoreEntry),
        OwnExitError::LocatorKept => DeletionEnd::Left(LeftBehind::KeyStoreNote),
        OwnExitError::UnusableLocatorKept => DeletionEnd::Left(LeftBehind::DamagedNote),
        _ => DeletionEnd::NotFinished,
    }
}

/// The port call `delete_profile`. An account with a node is one of a device
/// that was not removed: it is refused before the library is asked. After every
/// answer that is no refusal the session is over, so the runtime drops it here
/// and holds nothing of the account.
pub(super) async fn delete_profile(
    shared: &SharedState,
    password: SecretText,
) -> Result<(), DeletionFault> {
    let not_confirmed = |fault| DeletionFault::Refused(DeletionRefusal::Password(fault));
    let handle = {
        let state = shared.borrow();
        let session = state
            .session
            .as_ref()
            .ok_or(DeletionFault::Ended(DeletionEnd::NotFinished))?;
        if session.node.is_some() {
            return Err(not_confirmed(UnlockFault::Unclassified));
        }
        session.handle.clone()
    };
    // A text that is no password at all opens nothing, like a wrong one.
    let typed = GatePassword::new(password.as_str())
        .map_err(|_| not_confirmed(UnlockFault::WrongPasswordOrFactor))?;
    // The typed text is wiped before the call waits.
    drop(password);
    let answer = answer_of(handle.delete_this_device_profile(typed).await);
    if !matches!(answer, Err(DeletionFault::Refused(_))) {
        shut_down(shared).await;
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::{answer_of, delete_profile};
    use crate::backend::chat::session::Shared;
    use crate::backend::settings::LibrarySettings;
    use crate::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal, LeftBehind};
    use crate::port::first_run::{OpenStop, UnlockFault};
    use crate::secret::SecretText;
    use pigeon_sdk::error::SdkError;
    use pigeon_sdk::{HandleError, OwnExitError, ProfileError};
    use tokio::sync::mpsc;

    /// The answer of the port for a deletion the library ended with `error`.
    fn ended(error: OwnExitError) -> DeletionEnd {
        match answer_of(Err(HandleError::Deletion(error))) {
            Err(DeletionFault::Ended(end)) => end,
            other => panic!("the account is not closed after {other:?}"),
        }
    }

    #[test]
    fn a_refusal_before_the_close_leaves_the_account_open() {
        assert_eq!(answer_of(Ok(())), Ok(()));
        for (error, refusal) in [
            (HandleError::LinkingSendRunning, DeletionRefusal::Sending),
            (
                HandleError::Gate(ProfileError::RecordMissing),
                DeletionRefusal::Password(UnlockFault::Stopped(OpenStop::RecordMissing)),
            ),
            (
                HandleError::Busy,
                DeletionRefusal::Password(UnlockFault::Busy),
            ),
        ] {
            assert_eq!(answer_of(Err(error)), Err(DeletionFault::Refused(refusal)));
        }
    }

    #[test]
    fn each_end_of_a_deletion_has_its_own_answer() {
        for (error, end) in [
            (OwnExitError::KeyStoreNotReady, DeletionEnd::KeyStoreAway),
            (
                OwnExitError::Refused(SdkError::ProfileStale),
                DeletionEnd::NotStarted,
            ),
            (
                OwnExitError::Profile(ProfileError::RecordMissing),
                DeletionEnd::NotStarted,
            ),
            (
                OwnExitError::KeyStoreItemKept,
                DeletionEnd::Left(LeftBehind::KeyStoreEntry),
            ),
            (
                OwnExitError::LocatorKept,
                DeletionEnd::Left(LeftBehind::KeyStoreNote),
            ),
            (
                OwnExitError::UnusableLocatorKept,
                DeletionEnd::Left(LeftBehind::DamagedNote),
            ),
            (
                OwnExitError::FilesNotRemoved(std::io::ErrorKind::PermissionDenied),
                DeletionEnd::NotFinished,
            ),
        ] {
            assert_eq!(ended(error), end);
        }
    }

    #[test]
    fn an_answer_that_was_lost_or_is_not_known_never_says_that_nothing_was_deleted() {
        let not_finished = Err(DeletionFault::Ended(DeletionEnd::NotFinished));
        for error in [
            HandleError::Closed,
            HandleError::ActorPanicked,
            HandleError::Sdk(SdkError::ProfileStale),
        ] {
            assert_eq!(answer_of(Err(error)), not_finished);
        }
    }

    #[test]
    fn a_runtime_with_no_account_does_not_say_that_nothing_was_deleted() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime for the test");
        let library = LibrarySettings::defaults().expect("the defaults are taken");
        let (events, _kept) = mpsc::unbounded_channel();
        let password = SecretText::from_field("a password of a test".to_owned());
        assert_eq!(
            runtime.block_on(delete_profile(&Shared::new(events, library), password)),
            Err(DeletionFault::Ended(DeletionEnd::NotFinished))
        );
    }
}
