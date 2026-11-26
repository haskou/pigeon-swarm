// SPDX-License-Identifier: AGPL-3.0-only
//! A creation killed at each step of its order (spec section 3.15.7, *Order*
//! and *Clearing order*; ADR 0008 section 2.10): the staging database is built
//! and closed, the key file is written beside it, then the staging database is
//! renamed onto the database path. A kill before the rename leaves nothing that
//! opens, and the next creation at the path clears it and makes a profile of
//! its own; a kill after the rename leaves the profile, which opens. This is
//! order proof, not lost-write proof: a kill stops the process, and the kernel
//! keeps every write it was given.
//!
//! The creation runs in a second process, this test binary started again (the
//! pattern of `new_device_draft::tests::activation_lock`), over the real file
//! system wrapped by [`StopsAtTheStep`]: at the named step it reports the step
//! on standard output and waits on standard input. The test reads that report,
//! so the step is reached before the kill whatever the scheduling, and kills
//! the process with `Child::kill`. Real Argon2id at the test cost, real
//! AES-256-GCM wraps and real `SQLCipher` databases.

use crate::profile::environment::DraftEnvironment;
use std::{
    io::{self, BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

use super::*;

/// The variable that names the step of [`child_process_of_the_creation_kill_tests`].
/// Unset in every ordinary run of the test binary, where the child test returns
/// at once.
const STEP_VARIABLE: &str = "PIGEON_CREATION_KILL_STEP";

/// The variable that names the database the child creates.
const DATABASE_VARIABLE: &str = "PIGEON_CREATION_KILL_DATABASE";

/// The full name of [`child_process_of_the_creation_kill_tests`] for `--exact`.
const CHILD_TEST: &str = "profile::tests::creation_kill::child_process_of_the_creation_kill_tests";

/// What the child prints, followed by the name of its step, once it stands at
/// that step; it then waits for a line (or the end) of standard input.
const STEP_REPORT: &str = "CREATION-KILL-STEP=";

/// The password of the creation that the next creation must clear, never adopt.
const SECOND_PASSWORD: &str = "the password of the next creation";

/// A step of the creation order at which the child is killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillStep {
    /// At the entry of the key-file write: the staging database is built.
    BeforeTheKeyFile,
    /// At the entry of the rename: the key file is beside the staging database.
    BeforeThePromotion,
    /// Right after the rename returned: the database is at its path.
    AfterThePromotion,
}

const KILL_STEPS: [KillStep; 3] = [
    KillStep::BeforeTheKeyFile,
    KillStep::BeforeThePromotion,
    KillStep::AfterThePromotion,
];

impl KillStep {
    const fn name(self) -> &'static str {
        match self {
            Self::BeforeTheKeyFile => "before-the-key-file",
            Self::BeforeThePromotion => "before-the-promotion",
            Self::AfterThePromotion => "after-the-promotion",
        }
    }

    fn named(name: &str) -> Self {
        KILL_STEPS
            .into_iter()
            .find(|step| step.name() == name)
            .unwrap_or_else(|| panic!("no kill step is named {name}"))
    }

    /// The files a kill at this step leaves (spec section 3.15.7, *Order*).
    const fn files_left(self) -> FilesLeft {
        match self {
            Self::BeforeTheKeyFile => FilesLeft {
                key_file: false,
                staging_database: true,
                database: false,
            },
            Self::BeforeThePromotion => FilesLeft {
                key_file: true,
                staging_database: true,
                database: false,
            },
            Self::AfterThePromotion => FilesLeft {
                key_file: true,
                staging_database: false,
                database: true,
            },
        }
    }

    /// Reports this step on standard output and waits for a line of standard
    /// input, which the test never sends: it kills the process instead.
    fn report_and_wait(self) -> io::Result<()> {
        println!("{STEP_REPORT}{}", self.name());
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(())
    }
}

/// Which of the three files of a creation are at the path.
#[derive(Debug, PartialEq, Eq)]
struct FilesLeft {
    key_file: bool,
    staging_database: bool,
    database: bool,
}

impl FilesLeft {
    fn of(database: &Path) -> Self {
        Self {
            key_file: sibling(database, ".rootkey").exists(),
            staging_database: sibling(database, ".creating").exists(),
            database: database.exists(),
        }
    }
}

/// `<db><suffix>`, by the names of ADR 0008 section 2.10.
fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The real file system that stops a creation at one step of its order.
struct StopsAtTheStep(KillStep);

impl FileSystem for StopsAtTheStep {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if self.0 == KillStep::BeforeTheKeyFile
            && target.role() == TargetRole::Sibling(SiblingFile::KeyFile)
        {
            self.0.report_and_wait()?;
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        if self.0 == KillStep::BeforeThePromotion {
            self.0.report_and_wait()?;
        }
        PlatformFiles.promote_staging(promotion)?;
        if self.0 == KillStep::AfterThePromotion {
            self.0.report_and_wait()?;
        }
        Ok(())
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// Runs only in the child process that a kill test starts: a T2 creation (the
/// unit tests have no T1 store) at the database it is given, stopping at the
/// step it is given. The test kills it there, so it never returns from that
/// step.
#[test]
fn child_process_of_the_creation_kill_tests() {
    let (Some(step), Some(database)) = (
        std::env::var_os(STEP_VARIABLE),
        std::env::var_os(DATABASE_VARIABLE),
    ) else {
        return;
    };
    let step = KillStep::named(&step.to_string_lossy());
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
    let created = Profile::open_in(
        Path::new(&database),
        PASSWORD.as_bytes(),
        &seed,
        &StopsAtTheStep(step),
        &Environment::without_raise(),
    );
    panic!(
        "the creation went past its kill step {}: {:?}",
        step.name(),
        created.err()
    );
}

/// The child under test; killed and reaped on drop, so a failing test leaves
/// no process behind.
struct ChildUnderTest {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl ChildUnderTest {
    fn start(step: KillStep, database: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(STEP_VARIABLE, step.name())
            .env(DATABASE_VARIABLE, database)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    /// Reads the lines of the child until it reports `step`; panics with every
    /// line read when the child ends first or reports another step. The report
    /// is not at the start of its line: the harness of the child prints
    /// `test <name> ... ` with no line end before the test runs.
    fn wait_for_the_report(&mut self, step: KillStep) {
        let mut seen = Vec::new();
        loop {
            let mut line = String::new();
            let read = self.output.read_line(&mut line).unwrap();
            assert_ne!(read, 0, "the child ended before {}: {seen:?}", step.name());
            if let Some((_, reported)) = line.trim_end().split_once(STEP_REPORT) {
                assert_eq!(reported, step.name(), "{seen:?}");
                return;
            }
            seen.push(line);
        }
    }

    /// Kills the child, which must still be running at its step.
    fn kill(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "the child ended before its kill"
        );
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
}

impl Drop for ChildUnderTest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a creation at `database` in a child process, kills it at `step` once
/// it reported the step, and asserts the files it left, before anything else
/// opens the path.
fn kill_a_creation_at(step: KillStep, database: &Path) {
    let mut child = ChildUnderTest::start(step, database);
    child.wait_for_the_report(step);
    child.kill();
    assert_eq!(FilesLeft::of(database), step.files_left(), "{step:?}");
}

fn is_wrong_password(opened: &Result<Profile, ProfileError>) -> bool {
    matches!(
        opened,
        Err(ProfileError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    )
}

/// The next creation at `database` under the second password succeeds and
/// makes a profile of its own: it opens with the second password and not with
/// the first, so the killed creation was cleared, not adopted.
fn assert_the_next_creation_takes_the_path(database: &Path) {
    let created = Profile::open_or_create(database, SECOND_PASSWORD.as_bytes(), SEED);
    drop(created.unwrap());
    assert!(
        Profile::open_existing_in(
            database,
            SECOND_PASSWORD.as_bytes(),
            &DraftEnvironment::for_open()
        )
        .is_ok()
    );
    assert!(is_wrong_password(&Profile::open_existing_in(
        database,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open()
    )));
}

#[test]
fn a_creation_killed_before_its_key_file_is_taken_by_the_next_creation() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);

    kill_a_creation_at(KillStep::BeforeTheKeyFile, &database);

    let opened = Profile::open_existing_in(
        &database,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open(),
    );
    assert!(
        matches!(
            opened,
            Err(ProfileError::Store(StoreError::KeyFile(
                pigeon_store::error::KeyFileError::NoProfile
            )))
        ),
        "{:?}",
        opened.err()
    );
    assert_the_next_creation_takes_the_path(&database);
}

#[test]
fn a_creation_killed_between_its_key_file_and_its_promotion_is_taken_by_the_next_creation() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);

    kill_a_creation_at(KillStep::BeforeThePromotion, &database);

    let opened = Profile::open_existing_in(
        &database,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open(),
    );
    assert!(
        matches!(opened, Err(ProfileError::Store(StoreError::DatabaseFile))),
        "{:?}",
        opened.err()
    );
    assert_the_next_creation_takes_the_path(&database);
}

#[test]
fn a_creation_killed_after_its_promotion_opens() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);

    kill_a_creation_at(KillStep::AfterThePromotion, &database);

    let opened = Profile::open_existing_in(
        &database,
        PASSWORD.as_bytes(),
        &DraftEnvironment::for_open(),
    );
    assert!(opened.is_ok(), "{:?}", opened.err());
}
