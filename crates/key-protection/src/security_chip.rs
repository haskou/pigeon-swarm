// SPDX-License-Identifier: AGPL-3.0-only
//! The security chip of this target as one opaque value, and the one rule of
//! every question to it that names a stored key (ADR 0008 section 2.10).
//!
//! A dependent holds a [`SecurityChip`] and gives it to the operations of this
//! crate through [`crate::ports::Ports`]; it never gets the factor source out of
//! it. The charter that makes the source is minted here and nowhere else.
//!
//! The system library can end the program while it loads a stored key file.
//! `ask_with_a_stored_key` therefore leaves a mark beside the profile for the
//! time of the question. A mark that is found means a question without an answer:
//! the chip is not asked and the answer is temporary, so the program never ends
//! twice in a row. It is never key loss, because a power cut leaves the same mark.

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::{
    error_chain::chain_text,
    keystore::{FactorSource, TemporaryReason, security_chip_source},
};
use pigeon_store::key_files::KeyFiles;

use crate::{
    error::{KeyProtectionError, temporary},
    held_lock::FileLock,
};

/// The security chip of this device: the adapter of this target, or in a test a
/// double. It has no `Serialize`, `Display` or `Clone` and hands out no
/// reference to the source it holds.
pub struct SecurityChip {
    source: Box<dyn FactorSource>,
}

impl SecurityChip {
    /// The security chip of this target; one that has none answers that it is
    /// absent. No I/O.
    #[must_use]
    pub fn of_this_target() -> Self {
        Self {
            source: Box::new(security_chip_source(&KeyProtectionCharter::mint())),
        }
    }

    /// A chip of a test over `source`, a double made through the seal opening of
    /// `pigeon-platform`.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_a_test(source: Box<dyn FactorSource>) -> Self {
        Self { source }
    }

    /// The factor source of this value, for the operations of this crate.
    pub(crate) fn source(&self) -> &dyn FactorSource {
        self.source.as_ref()
    }
}

/// The answer of `ask`, a question to the chip that names the stored key of
/// `files`, with the mark on disk for its time (see the module documentation).
/// A mark that cannot be removed or written stops nothing, or the profile would
/// be locked for ever. A handle without the lock (a test only) asks unmarked.
///
/// # Errors
/// A temporary `ServiceInterrupted`, with the chip not asked, when a mark was
/// found; else the errors of `ask`.
pub(crate) fn ask_with_a_stored_key<Answer>(
    files: &KeyFiles<'_>,
    lock: &mut dyn FileLock,
    ask: impl FnOnce() -> Result<Answer, KeyProtectionError>,
) -> Result<Answer, KeyProtectionError> {
    let Ok(held) = lock.profile_lock() else {
        return ask();
    };
    match files.take_the_chip_mark(held) {
        Ok(true) => return Err(temporary(TemporaryReason::ServiceInterrupted)),
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(error = %chain_text(&error), "the mark of an earlier question to the security chip could not be removed");
        }
    }
    if let Err(error) = files.set_the_chip_mark(held) {
        tracing::warn!(error = %chain_text(&error), "the mark of a question to the security chip could not be written");
    }
    let answer = ask();
    if let Err(error) = files.remove_the_chip_mark(held) {
        tracing::warn!(error = %chain_text(&error), "the mark of a question to the security chip could not be removed");
    }
    answer
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        io,
        panic::{AssertUnwindSafe, catch_unwind},
        path::{Path, PathBuf},
    };

    use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
    use pigeon_platform::key_files::{KeyFileTarget, SiblingFile, TargetRole};
    use pigeon_store::key_files::{FileSystem, PlatformFiles};

    use super::{KeyFiles, KeyProtectionError, TemporaryReason, ask_with_a_stored_key, temporary};
    use crate::{
        held_lock::HeldLock,
        test_support::{
            file_system::{FileOverrides, Forwarding},
            shared_lock::SharedLock,
        },
    };

    const MARK: TargetRole = TargetRole::Sibling(SiblingFile::ChipAsked);

    /// The real files of a profile, with the operations on the mark that fail.
    #[derive(Default)]
    struct Mark {
        cannot_be_written: bool,
        cannot_be_removed: bool,
    }

    impl FileOverrides for Mark {
        fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
            if self.cannot_be_written && target.role() == MARK {
                return Err(io::Error::other("disk full"));
            }
            PlatformFiles.write_atomically(target, bytes)
        }

        fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
            if self.cannot_be_removed && target.role() == MARK {
                return Err(io::Error::other("read-only"));
            }
            PlatformFiles.remove(target)
        }
    }

    /// A profile path with its lock, and the questions that reached the chip.
    struct Scene {
        directory: tempfile::TempDir,
        lock: HeldLock,
        questions: Cell<usize>,
    }

    impl Scene {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let lock = HeldLock::take(&directory.path().join("profile.db")).unwrap();
            Self {
                directory,
                lock,
                questions: Cell::new(0),
            }
        }

        fn database(&self) -> PathBuf {
            self.directory.path().join("profile.db")
        }

        fn mark(&self) -> PathBuf {
            self.directory.path().join("profile.db.chip-asked")
        }

        fn ask(
            &mut self,
            files: &dyn FileSystem,
            answer: impl FnOnce() -> Result<u8, KeyProtectionError>,
        ) -> Result<u8, KeyProtectionError> {
            let database = self.database();
            let files = KeyFiles::new(&database, files).unwrap();
            ask_with_a_stored_key(&files, &mut self.lock, || {
                self.questions.set(self.questions.get() + 1);
                answer()
            })
        }
    }

    fn is_interrupted(answer: &Result<u8, KeyProtectionError>) -> bool {
        matches!(
            answer,
            Err(KeyProtectionError::Protection(
                LocalProtectionError::Factor(FactorError::Temporary(
                    TemporaryReason::ServiceInterrupted
                ))
            ))
        )
    }

    fn exists(path: &Path) -> bool {
        path.symlink_metadata().is_ok()
    }

    /// The mark is on disk while the chip is asked and gone after any answer.
    #[test]
    fn a_question_has_its_mark_until_any_answer() {
        for good in [true, false] {
            let mut scene = Scene::new();
            let mark = scene.mark();

            let answer = scene.ask(&PlatformFiles, || {
                assert_eq!(std::fs::read(&mark).unwrap(), b"");
                if good {
                    Ok(7)
                } else {
                    Err(temporary(TemporaryReason::StoreLocked))
                }
            });

            assert_eq!(answer.is_ok(), good);
            assert!(!is_interrupted(&answer), "the answer is the chip's own");
            assert_eq!(scene.questions.get(), 1);
            assert!(!exists(&mark), "good: {good}");
        }
    }

    /// A question that never came back leaves its mark: the next call answers
    /// without the chip and takes the mark away, and the one after it asks again.
    #[test]
    fn a_question_without_an_answer_costs_one_call_that_does_not_ask() {
        let mut scene = Scene::new();
        let stopped = catch_unwind(AssertUnwindSafe(|| {
            scene.ask(&PlatformFiles, || panic!("the program ends here"))
        }));
        assert!(stopped.is_err());
        assert!(exists(&scene.mark()), "the mark stays");

        let next = scene.ask(&PlatformFiles, || Ok(1));
        assert!(is_interrupted(&next), "{next:?}");
        assert_eq!(scene.questions.get(), 1, "the chip is not asked");
        assert!(!exists(&scene.mark()));

        assert!(matches!(scene.ask(&PlatformFiles, || Ok(2)), Ok(2)));
        assert_eq!(scene.questions.get(), 2);
    }

    /// A mark that cannot be removed or written must not lock the profile for ever.
    #[test]
    fn a_mark_that_cannot_be_removed_or_written_does_not_stop_the_question() {
        for (left_over, cannot_be_written, cannot_be_removed) in [
            (true, false, true),
            (true, true, true),
            (false, true, false),
            (false, false, true),
        ] {
            let mut scene = Scene::new();
            if left_over {
                std::fs::write(scene.mark(), b"").unwrap();
            }
            let files = Forwarding(Mark {
                cannot_be_written,
                cannot_be_removed,
            });
            let row = (left_over, cannot_be_written, cannot_be_removed);

            assert!(matches!(scene.ask(&files, || Ok(3)), Ok(3)), "{row:?}");
            assert_eq!(scene.questions.get(), 1, "{row:?}");
        }
    }

    #[test]
    fn a_handle_that_holds_no_lock_asks_without_a_mark() {
        let scene = Scene::new();
        let files = KeyFiles::new(&scene.database(), &PlatformFiles).unwrap();
        std::fs::write(scene.mark(), b"").unwrap();

        let answer = ask_with_a_stored_key(&files, &mut SharedLock, || Ok(4));

        assert!(matches!(answer, Ok(4)));
        assert!(exists(&scene.mark()), "no file is touched without the lock");
    }
}
