// SPDX-License-Identifier: AGPL-3.0-only
//! What a change of the password of an open profile answers when the file system fails at any of
//! its steps, and what the key file opens with afterwards: exactly one of the two passwords, the
//! one the answer names (ADR 0008 section 2.10).

use std::{
    io,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

use pigeon_platform::key_files::{KeyFileTarget, ReadError};
use pigeon_store::{error::StoreError, key_files::PlatformFiles};

use super::{helpers::existing_profile, *};
use crate::{
    error::StoreCause,
    profile::{
        environment::ProfileEnvironment,
        password_change::{ChangeFailure, PasswordChanged, gap},
    },
    test_files::sibling,
};

const NEW_PASSWORD: &str = "a different long passphrase 42";

/// What happens to the one write of the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// It is done.
    Done,
    /// It fails before the new key file is in place.
    NotDone,
    /// The new key file is in place and the last sync fails.
    DoneAndNotConfirmed,
}

/// The real file system, except that the read with the number `failing_read` (from 1) fails once
/// and the write ends as `write` says.
struct FailsAt {
    failing_read: Option<usize>,
    write: Write,
    reads: AtomicUsize,
}

impl FileOverrides for FailsAt {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        let number = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        if self.failing_read == Some(number) {
            return Err(ReadError::Io(io::Error::other("the disk does not answer")));
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        match self.write {
            Write::Done => PlatformFiles.write_atomically(target, bytes),
            Write::NotDone => Err(io::Error::other("disk full")),
            Write::DoneAndNotConfirmed => {
                PlatformFiles.write_atomically(target, bytes)?;
                Err(io::Error::other("the last sync failed"))
            }
        }
    }
}

/// The three answers, with what the profile then opens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Unchanged,
    Changed,
    NotConfirmed,
}

fn opens_with(path: &Path, password: &str) -> bool {
    Profile::open_existing_in(path, password.as_bytes(), &ProfileEnvironment::for_open()).is_ok()
}

#[test]
fn a_stop_at_any_step_leaves_one_password_that_opens_and_the_answer_tells_which() {
    /// The step that fails, the answer, and whether the new password is the one that opens.
    struct Case {
        name: &'static str,
        failing_read: Option<usize>,
        write: Write,
        answer: Answer,
        new_opens: bool,
    }
    let case = |name, failing_read, write, answer, new_opens| Case {
        name,
        failing_read,
        write,
        answer,
        new_opens,
    };
    let cases = [
        case("no step", None, Write::Done, Answer::Changed, true),
        case("first read", Some(1), Write::Done, Answer::Unchanged, false),
        case(
            "read of the proof",
            Some(2),
            Write::Done,
            Answer::Unchanged,
            false,
        ),
        case(
            "read before the write",
            Some(3),
            Write::Done,
            Answer::Unchanged,
            false,
        ),
        case("write", None, Write::NotDone, Answer::Unchanged, false),
        case(
            "last sync",
            None,
            Write::DoneAndNotConfirmed,
            Answer::NotConfirmed,
            true,
        ),
        case(
            "last sync and the read after it",
            Some(4),
            Write::DoneAndNotConfirmed,
            Answer::NotConfirmed,
            true,
        ),
        case(
            "write and the read after it",
            Some(4),
            Write::NotDone,
            Answer::NotConfirmed,
            false,
        ),
    ];
    for Case {
        name,
        failing_read,
        write,
        answer,
        new_opens,
    } in cases
    {
        let directory = tempfile::tempdir().unwrap();
        let path = existing_profile(&directory);
        let profile =
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
                .unwrap();
        let before = files_of(directory.path());

        let ended = profile
            .change_password_in(
                PASSWORD.as_bytes(),
                NEW_PASSWORD.as_bytes(),
                &Forwarding(FailsAt {
                    failing_read,
                    write,
                    reads: AtomicUsize::new(0),
                }),
                &Environment::without_raise(),
            )
            .map_or_else(ChangeFailure::into_answer, |()| {
                Ok(PasswordChanged::Changed)
            });

        let told = match &ended {
            Ok(PasswordChanged::Changed) => Answer::Changed,
            Ok(PasswordChanged::NotConfirmed) => Answer::NotConfirmed,
            Err(ProfileError::Store(StoreCause(StoreError::Io(io::ErrorKind::Other)))) => {
                Answer::Unchanged
            }
            Err(other) => panic!("{name}: {other:?}"),
        };
        assert_eq!(told, answer, "{name}");
        if answer == Answer::Unchanged {
            assert_eq!(files_of(directory.path()), before, "{name}");
        }
        drop(profile);
        assert_eq!(opens_with(&path, NEW_PASSWORD), new_opens, "{name}: new");
        assert_eq!(opens_with(&path, PASSWORD), !new_opens, "{name}: old");
    }
}

/// The call of the command line keeps the error of a write that was not confirmed.
#[test]
fn a_change_that_was_not_confirmed_is_an_error_of_the_store_for_the_call_on_the_profile() {
    let failure = ChangeFailure::NotConfirmed(StoreError::Io(io::ErrorKind::Other).into());

    assert!(matches!(
        failure.into_error(),
        ProfileError::Store(StoreCause(StoreError::Io(io::ErrorKind::Other)))
    ));
}

#[test]
fn a_change_whose_panic_poisoned_the_lock_refuses_every_later_change_and_the_removal() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let profile =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    let before = files_of(directory.path());
    let armed = gap::when_a_change_starts(|| panic!("the change panics on purpose"));
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        profile.change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes())
    }));
    assert!(panicked.is_err());
    drop(armed);

    let refused = profile.change_password(PASSWORD.as_bytes(), NEW_PASSWORD.as_bytes());

    assert!(matches!(refused, Err(ProfileError::LockPoisoned)));
    assert_eq!(files_of(directory.path()), before);
    let kept = profile.remove_files(
        &PlatformFiles,
        &test_environment::key_store_of_this_thread(),
    );
    assert!(matches!(kept, Err(ProfileError::LockPoisoned)));
    assert!(sibling(&path, ".rootkey").exists(), "no key file went");
}
