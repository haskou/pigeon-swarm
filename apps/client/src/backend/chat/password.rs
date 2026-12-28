// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that changes the password of the open account.
//!
//! "Nothing was changed" comes from two answers only: the refusal that the
//! account library names so, and a full queue, which took nothing. Every other
//! error may have come after the write, also one that this client does not know:
//! a person who was told "not changed" would throw the new password away and
//! could be locked out.

use std::rc::Rc;

use pigeon_sdk::{GatePassword, HandleError, NewPassword, PasswordChanged as Ended};

use super::super::mapping::change_fault;
use super::session::SharedState;
use super::talk::one_send;
use crate::port::first_run::UnlockFault;
use crate::port::password::{ChangeFault, PasswordChanged};
use crate::secret::ChangeEntry;

/// The answer of the port for `ended`.
fn answer_of(ended: Result<Ended, HandleError>) -> Result<PasswordChanged, ChangeFault> {
    match ended {
        Ok(Ended::Changed) => Ok(PasswordChanged::Confirmed),
        Err(HandleError::PasswordUnchanged(error)) => Err(change_fault(&error)),
        Err(HandleError::Busy) => Err(ChangeFault::NotChanged),
        Err(HandleError::Closed | HandleError::ActorPanicked) => Err(ChangeFault::Closed),
        Ok(Ended::NotConfirmed) | Err(_) => Ok(PasswordChanged::NotConfirmed),
    }
}

/// The port call `change_password`, in its turn behind the send that runs. The
/// new password is judged first, as the library does it. The library queues the
/// change at the call, so the call is made in that turn and not before it.
pub(super) async fn change_password(
    shared: &SharedState,
    entry: ChangeEntry,
) -> Result<PasswordChanged, ChangeFault> {
    let new = match NewPassword::new(entry.new.as_str()) {
        Ok(new) => new,
        Err(error) => return answer_of(Err(error)),
    };
    // A text that is no password at all opens nothing, like a wrong one.
    let current = GatePassword::new(entry.current.as_str())
        .map_err(|_| ChangeFault::Current(UnlockFault::WrongPasswordOrFactor))?;
    // The typed texts are wiped before the call waits for its turn.
    drop(entry);
    let (handle, lock, gate) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(ChangeFault::Closed)?;
        (
            session.handle.clone(),
            Rc::clone(&session.send_lock),
            Rc::clone(&session.loop_gate),
        )
    };
    let step = async { handle.change_password(current, new).await };
    answer_of(one_send(&lock, &gate, step).await)
}

#[cfg(test)]
mod tests {
    use super::{Ended, answer_of, change_password};
    use crate::backend::chat::session::Shared;
    use crate::backend::settings::LibrarySettings;
    use crate::port::first_run::{ProtectRefusal, UnlockFault};
    use crate::port::password::{ChangeFault, PasswordChanged};
    use crate::secret::{ChangeEntry, SecretText};
    use pigeon_sdk::error::SdkError;
    use pigeon_sdk::{HandleError, NewPassword, ProfileError};
    use tokio::sync::mpsc;

    /// The answer of the call for these texts, with no account open.
    fn asked(current: &str, new: &str) -> Result<PasswordChanged, ChangeFault> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime for the test");
        let library = LibrarySettings::defaults().expect("the defaults are taken");
        let (events, _kept) = mpsc::unbounded_channel();
        let entry = ChangeEntry {
            current: SecretText::from_field(current.to_owned()),
            new: SecretText::from_field(new.to_owned()),
        };
        runtime.block_on(change_password(&Shared::new(events, library), entry))
    }

    #[test]
    fn each_end_of_a_change_has_its_own_answer() {
        for (ended, answer) in [
            (Ended::Changed, PasswordChanged::Confirmed),
            (Ended::NotConfirmed, PasswordChanged::NotConfirmed),
        ] {
            assert_eq!(answer_of(Ok(ended)), Ok(answer));
        }
        for closed in [HandleError::Closed, HandleError::ActorPanicked] {
            assert_eq!(answer_of(Err(closed)), Err(ChangeFault::Closed));
        }
    }

    #[test]
    fn an_unknown_error_never_says_nothing_was_changed() {
        for error in [
            HandleError::Sdk(SdkError::OwnDeviceRemoved),
            HandleError::Sdk(SdkError::ProfileStale),
        ] {
            assert_eq!(answer_of(Err(error)), Ok(PasswordChanged::NotConfirmed));
        }
        // The control: the refusal that says so, and a queue that took nothing.
        for error in [
            HandleError::PasswordUnchanged(ProfileError::RecordMissing),
            HandleError::Busy,
        ] {
            assert_eq!(answer_of(Err(error)), Err(ChangeFault::NotChanged));
        }
    }

    #[test]
    fn a_new_password_that_breaks_a_rule_is_refused_before_anything_is_asked() {
        let short = Err(ChangeFault::New(ProtectRefusal::PasswordTooShort));
        assert_eq!(asked("the current one of a test", "short"), short);
        assert_eq!(asked("", ""), short);
        let Err(error) = NewPassword::new("a new one with \u{e000} in it") else {
            panic!("a private character is no part of a password");
        };
        let refused = answer_of(Err(error));
        let Err(ChangeFault::New(ProtectRefusal::PasswordCharacter(place))) = refused else {
            panic!("no place in {refused:?}");
        };
        assert_eq!(place.get(), 16);
    }

    #[test]
    fn a_current_text_that_is_no_password_is_a_wrong_one_and_no_account_is_not_known() {
        let new = "a new password for a test";
        let wrong = ChangeFault::Current(UnlockFault::WrongPasswordOrFactor);
        assert_eq!(asked("", new), Err(wrong));
        assert_eq!(asked("the current one", new), Err(ChangeFault::Closed));
    }
}
