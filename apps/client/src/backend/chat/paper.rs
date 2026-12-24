// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that checks the paper copy of the recovery seed.
//!
//! The account library reads the typed text, finds a check letter that does not
//! fit and compares the seed with the open account; nothing here looks at a
//! character or counts one. An answer this client does not know is a check that
//! did not run: never a match, and never the seed of another account.
//!
//! A pasted copy of the text is cleared from the pasteboard after a match only.

use pigeon_sdk::HandleError;
use pigeon_sdk::handle::{PaperSeedCheck, TypedSeed, TypedSeedError};

use super::account::Account;
use super::session::SharedState;
use crate::port::paper::{PaperCopy, PaperFault};
use crate::secret::SecretText;

/// The answer of the port for `checked`.
fn answer_of(checked: Result<PaperSeedCheck, HandleError>) -> Result<PaperCopy, PaperFault> {
    match checked {
        Ok(PaperSeedCheck::Match) => Ok(PaperCopy::Match),
        Ok(PaperSeedCheck::NoMatch) => Ok(PaperCopy::NoMatch),
        Ok(PaperSeedCheck::RetypeGroups(groups)) => groups_of(&groups)
            .map(PaperCopy::Groups)
            .ok_or(PaperFault::NotChecked),
        Ok(PaperSeedCheck::NotASeed(_)) => Ok(PaperCopy::NotASeed),
        Err(HandleError::Closed | HandleError::ActorPanicked) => Err(PaperFault::Closed),
        Ok(_) | Err(_) => Err(PaperFault::NotChecked),
    }
}

/// The numbers `groups`, which the library counts from 1. `None` when there is
/// none, and when one is no number of a group: a sentence with no group, or
/// with a wrong one, is never drawn.
fn groups_of(groups: &[usize]) -> Option<Vec<u8>> {
    let numbers: Option<Vec<u8>> = groups
        .iter()
        .map(|number| u8::try_from(*number).ok().filter(|number| *number > 0))
        .collect();
    numbers.filter(|numbers| !numbers.is_empty())
}

/// The port call `check_paper_copy`.
pub(super) async fn check_paper_copy(
    shared: &SharedState,
    typed: SecretText,
) -> Result<PaperCopy, PaperFault> {
    let handle = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(PaperFault::Closed)?;
        session.handle.clone()
    };
    compared(shared, typed, async |seed| {
        handle.check_paper_seed(seed).await
    })
    .await
}

/// The answer of `ask`, the comparison of the library, for `typed`. A text that
/// matched is moved to the pasteboard port, which wipes it and answers nothing.
/// Any other text is data of the person and stays where it was copied from: it
/// is wiped here, as it is with no port and when a lock stops the task.
async fn compared<A: Account>(
    shared: &SharedState<A>,
    typed: SecretText,
    ask: impl AsyncFnOnce(TypedSeed) -> Result<PaperSeedCheck, HandleError>,
) -> Result<PaperCopy, PaperFault> {
    let seed = match TypedSeed::new(typed.as_str()) {
        Ok(seed) => seed,
        // Longer than any written form of a seed.
        Err(TypedSeedError::TooLong) => return Ok(PaperCopy::NotASeed),
        Err(_) => return Err(PaperFault::NotChecked),
    };
    let answer = answer_of(ask(seed).await);
    if answer == Ok(PaperCopy::Match)
        && let Some(pasteboard) = &shared.borrow().pasted_seed
    {
        pasteboard.clear_if_still_held(typed);
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::{answer_of, compared, groups_of};
    use crate::backend::chat;
    use crate::backend::chat::account::recording::account;
    use crate::backend::chat::removal::tests::Idle;
    use crate::backend::chat::session::{ChatSession, Shared, SharedState};
    use crate::backend::chat::thread::{shut_down, spawn};
    use crate::backend::settings::LibrarySettings;
    use crate::port::chat::SessionPort as _;
    use crate::port::doubles::pasteboard::PastedSeedDouble;
    use crate::port::paper::{PaperCopy, PaperFault};
    use crate::port::pasted_seed::{PastedCopy, PastedSeed};
    use crate::secret::SecretText;
    use pigeon_sdk::HandleError;
    use pigeon_sdk::handle::PaperSeedCheck;
    use pigeon_sdk::recovery::{RecoveryError, RecoverySeed};
    use tokio::sync::{mpsc, oneshot};
    use tokio::task::{LocalSet, yield_now};

    /// A planted text. The answers of the library are given by the test.
    const PLANTED: &str = "PLANTED-9Q4X7";

    /// Runs `test` over a session whose paper copies go to `pasted_seed`.
    fn on_runtime(
        pasted_seed: Option<Box<dyn PastedSeed>>,
        test: impl AsyncFnOnce(SharedState<Idle>),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime for the test");
        let library = LibrarySettings::defaults().expect("the defaults are taken");
        let (events, _kept) = mpsc::unbounded_channel();
        let shared = Shared::<Idle>::new(events, library);
        {
            let mut state = shared.borrow_mut();
            state.session = Some(ChatSession::new(Idle, None, account(9)));
            state.pasted_seed = pasted_seed;
        }
        LocalSet::new().block_on(&runtime, test(shared));
    }

    /// Every answer of the library to a check.
    fn answers() -> [Result<PaperSeedCheck, HandleError>; 7] {
        let Err(RecoveryError::Seed(cause)) = RecoverySeed::parse("0") else {
            panic!("one character is no seed");
        };
        [
            Ok(PaperSeedCheck::Match),
            Ok(PaperSeedCheck::NoMatch),
            Ok(PaperSeedCheck::RetypeGroups(vec![7])),
            Ok(PaperSeedCheck::NotASeed(cause)),
            Err(HandleError::Busy),
            Err(HandleError::Closed),
            Err(HandleError::ActorPanicked),
        ]
    }

    #[test]
    fn only_a_paper_copy_that_matches_reaches_the_clipboard_port() {
        for answer in answers() {
            let double = PastedSeedDouble::default();
            let name = format!("{answer:?}");
            let matched = matches!(answer, Ok(PaperSeedCheck::Match));
            on_runtime(Some(Box::new(double.clone())), async |shared| {
                let typed = SecretText::from_field(PLANTED.to_owned());
                let said = compared(&shared, typed, async |_| {
                    // Not before the library answered.
                    assert_eq!(double.seen(), Vec::<String>::new());
                    answer
                })
                .await;
                assert_eq!(said == Ok(PaperCopy::Match), matched, "{name}");
            });
            let handed: &[&str] = if matched { &[PLANTED] } else { &[] };
            assert_eq!(double.seen(), handed, "{name}");
        }
    }

    #[test]
    fn a_text_too_long_for_a_seed_reaches_neither_the_library_nor_the_clipboard_port() {
        let double = PastedSeedDouble::default();
        on_runtime(Some(Box::new(double.clone())), async |shared| {
            let typed = SecretText::from_field("a".repeat(100_000));
            let said = compared(&shared, typed, async |_| panic!("the library is asked")).await;
            assert_eq!(said, Ok(PaperCopy::NotASeed));
        });
        assert_eq!(double.seen(), Vec::<String>::new());
    }

    #[test]
    fn a_lock_during_the_check_reaches_no_clipboard_port() {
        for locks in [false, true] {
            let double = PastedSeedDouble::default();
            on_runtime(Some(Box::new(double.clone())), async |shared| {
                let (answer, library) = oneshot::channel();
                let (reply, said) = oneshot::channel();
                spawn(&shared, reply, |state| async move {
                    let typed = SecretText::from_field(PLANTED.to_owned());
                    compared(&state, typed, async |_| {
                        library.await.expect("the library answers")
                    })
                    .await
                });
                yield_now().await;
                if locks {
                    shut_down(&shared).await;
                    assert!(answer.send(Ok(PaperSeedCheck::Match)).is_err());
                    assert!(said.await.is_err(), "a stopped check answers nothing");
                } else {
                    // The control: with no lock the same check reaches it.
                    assert!(answer.send(Ok(PaperSeedCheck::Match)).is_ok());
                    assert_eq!(said.await, Ok(Ok(PaperCopy::Match)));
                }
            });
            assert_eq!(double.seen().len(), usize::from(!locks));
        }
    }

    #[test]
    fn the_check_says_that_the_app_tries_exactly_where_a_port_is() {
        for (port, copy) in [
            (Some(PastedSeedDouble::default()), PastedCopy::Tried),
            (None, PastedCopy::Left),
        ] {
            let boxed = port.map(|double| -> Box<dyn PastedSeed> { Box::new(double) });
            let library = LibrarySettings::defaults().expect("the defaults are taken");
            let (backend, _inbox) = chat::start(library, boxed).expect("the runtime starts");
            assert_eq!(backend.pasted_copy(), copy);
        }
        // Without one a match is a match, and nothing is called.
        on_runtime(None, async |shared| {
            let typed = SecretText::from_field(PLANTED.to_owned());
            let said = compared(&shared, typed, async |_| Ok(PaperSeedCheck::Match)).await;
            assert_eq!(said, Ok(PaperCopy::Match));
        });
    }

    #[test]
    fn each_answer_of_the_library_has_its_own_answer_of_the_port() {
        for (checked, answer) in [
            (PaperSeedCheck::Match, PaperCopy::Match),
            (PaperSeedCheck::NoMatch, PaperCopy::NoMatch),
            (
                PaperSeedCheck::RetypeGroups(vec![1, 7, 16]),
                PaperCopy::Groups(vec![1, 7, 16]),
            ),
        ] {
            assert_eq!(answer_of(Ok(checked)), Ok(answer));
        }
    }

    #[test]
    fn a_call_that_did_not_run_is_no_answer_about_the_seed() {
        assert_eq!(
            answer_of(Err(HandleError::Busy)),
            Err(PaperFault::NotChecked)
        );
        for closed in [HandleError::Closed, HandleError::ActorPanicked] {
            assert_eq!(answer_of(Err(closed)), Err(PaperFault::Closed));
        }
    }

    #[test]
    fn groups_that_name_none_are_a_check_that_did_not_run() {
        for groups in [vec![], vec![0], vec![7, 300]] {
            assert_eq!(groups_of(&groups), None, "{groups:?}");
            assert_eq!(
                answer_of(Ok(PaperSeedCheck::RetypeGroups(groups))),
                Err(PaperFault::NotChecked)
            );
        }
    }
}
