// SPDX-License-Identifier: AGPL-3.0-only
//! The real backend of the first-run flow, on the account library and a
//! profile folder of its own.
//!
//! Every seed is made by the library, every profile is a real profile in a
//! temporary folder, and every answer is the typed state the window would
//! show. No test needs a node: the publication of the backend is sent to a
//! port of this computer that nothing listens on, and an account that must
//! open is published first to a directory in memory (`support/directory.rs`),
//! because an account that no node confirmed never opens.
//!
//! The tests that open a profile fail with the `TargetRefused` state on a
//! target the platform gate does not admit.

use pigeon_client::port::first_run::NodeBackend as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{JoinHandle, Thread};
use std::time::{Duration, Instant, SystemTime};

use pigeon_crypto::mothers::doubles::FixedMemory;
use pigeon_platform::{
    clock::{Clock, SystemClock},
    key_files::{read_settings_file, update_settings_file},
    memory::MemInfo,
    monotonic::ManualMonotonicClock,
};
use pigeon_proto::directory::ErrorCode;
use pigeon_sdk::new_device_draft::ProfileEnvironment;

use pigeon_client::backend;
use pigeon_client::backend::sdk_first_run::{
    PROFILE_DATABASE_FILE, SdkFirstRunBackend, stored_node,
};
use pigeon_client::driver::{self, Carried};
use pigeon_client::model::first_run::{
    CameFrom, Effect, Event, ExistingEvent, FirstRun, FolderEvent, FolderPage, Outcome, Restore,
    RestoreEvent, Stage, UnlockEvent, Welcome, WelcomeEvent,
};
use pigeon_client::port::chat::{
    ChatPage, ContactPage, ContactsPort, Findable, HistoryPort, SessionPort, StartFault,
    StoredPort, StoredRequests,
};
use pigeon_client::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal, RemainsFault};
use pigeon_client::port::first_run::{
    AccountNode, AfterPublish, CharacterPlace, CreateFault, DisplayName, FindFault,
    FirstRunBackend, GiveUp, GiveUpCause, GiveUpFault, GroupAsked, GroupCheck, Leftover, Lookup,
    LowerTierChoice, MemorySize, NamesFault, NodeAddress, NodeEntry, NodeRefusal, OpenAppFault,
    OpenStop, ProfileStart, ProtectRefusal, PublishFailure, PublishFault, RemovedBecause,
    RestoreEnd, RestoreFailure, RestoreFault, RestoreLeft, SeedFault, SeedProblem, SendAgainFault,
    SessionFault, Tier, Unfinished, UnlockAnswer, UnlockFault, UnlockPolicy, Unlocked,
    UsernameText,
};
use pigeon_client::port::password::{BrokenRule, PasswordRules as _};
use pigeon_client::port::space::{KEEP_MIN, KeepFault, KeepNewest};
use pigeon_client::port::username::UsernameFault;
use pigeon_client::secret::{AnswerShape, SecretText, answer_shape};
use pigeon_client::start_folder;
use pigeon_sdk::{OpenedAccount, UnfinishedState, port::DirectoryConnector};
use pigeon_test_support::child_test::run_child_test;

#[path = "support/accounts.rs"]
mod accounts;
#[path = "support/directory.rs"]
mod directory;
#[path = "support/silence.rs"]
mod silence;

use accounts::{FirstDevice, Reached};
use directory::{Answers, FIRST_PUBLICATION_REQUESTS, MemoryDirectories};
use silence::{Held, Silent, SilentDirectories, SilentNode, wait_for, without_a_wait};

/// A node address with the form the library accepts. Nothing listens on its
/// port.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The password of the profiles these tests make.
const PASSWORD: &str = "four random words typed here";

/// Wakes the thread that waits for a future.
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to its end on this thread, as the UI runtime does in the
/// window.
fn block_on<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::park();
    }
}

/// The environment of the library without a key store: a profile of these tests
/// leaves no item in the one of the user.
fn no_key_store() -> ProfileEnvironment {
    ProfileEnvironment::for_open().without_key_store()
}

/// A backend for the profile folder `dir`.
fn start(dir: &Path) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start_with_environment(dir.to_path_buf(), no_key_store) {
        Ok(backend) => backend,
        Err(error) => panic!("the backend does not start: {error}"),
    }
}

/// A new, empty folder that the start accepts and that is removed when the
/// test ends.
fn folder() -> tempfile::TempDir {
    match pigeon_platform::data_dir::private_tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("no temporary folder: {error}"),
    }
}

/// The names of what `dir` holds.
fn entries(dir: &Path) -> Vec<String> {
    let Ok(read) = pigeon_test_support::files::read_dir(dir) else {
        panic!("the folder cannot be read");
    };
    let mut names: Vec<String> = read
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// What one display of a seed gave: the sixteen groups and their check letters
/// as shown, and the group the backend asks back.
struct Shown {
    groups: Vec<String>,
    checks: Vec<String>,
    asked: GroupAsked,
    displays: usize,
}

impl Shown {
    /// The asked group and its check letter.
    fn asked_back(&self) -> (&str, &str) {
        let index = usize::from(self.asked.number()) - 1;
        (&self.groups[index], &self.checks[index])
    }

    /// The text of the asked group, as the person reads it from the notes.
    fn right_answer(&self) -> SecretText {
        SecretText::from_field(self.asked_back().0.to_owned())
    }

    /// The asked group with its check letter after it.
    fn right_answer_with_letter(&self) -> SecretText {
        let (group, check) = self.asked_back();
        SecretText::from_field(format!("{group}{check}"))
    }

    /// The asked group with a letter that is not its check letter.
    fn right_answer_with_a_wrong_letter(&self) -> SecretText {
        let (group, check) = self.asked_back();
        let wrong = if check == "a" { 'b' } else { 'a' };
        SecretText::from_field(format!("{group}{wrong}"))
    }

    /// Four characters that are not the asked group.
    fn wrong_answer(&self) -> SecretText {
        let index = usize::from(self.asked.number()) - 1;
        let right = &self.groups[index];
        let first = if right.starts_with('a') { 'b' } else { 'a' };
        let wrong: String = std::iter::once(first)
            .chain(right.chars().skip(1))
            .collect();
        SecretText::from_field(wrong)
    }
}

/// Asks `backend` for a new seed and keeps what it showed.
fn reveal(backend: &SdkFirstRunBackend) -> Shown {
    let mut groups = Vec::new();
    let mut checks = Vec::new();
    let mut displays = 0;
    let asked = backend.reveal_seed(&mut |sheet| {
        displays += 1;
        groups = sheet.groups().map(|group| group.data.to_owned()).collect();
        checks = sheet.groups().map(|group| group.check.to_owned()).collect();
    });
    match asked {
        Ok(asked) => Shown {
            groups,
            checks,
            asked,
            displays,
        },
        Err(fault) => panic!("no seed was shown: {fault:?}"),
    }
}

/// Sets the password as the window does: with the selection of the library
/// first, and with the lower level only after the key store could not answer.
/// Gives the choice that passed.
fn protect(backend: &SdkFirstRunBackend) -> LowerTierChoice {
    let password = || SecretText::from_field(PASSWORD.to_owned());
    let first = LowerTierChoice::FollowSelection;
    match block_on(backend.set_password(password(), first)) {
        Ok(()) => first,
        Err(ProtectRefusal::KeyStoreTemporary) => {
            let lower = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
            assert_eq!(block_on(backend.set_password(password(), lower)), Ok(()));
            lower
        }
        Err(refusal) => panic!("the password step answered {refusal:?}"),
    }
}

/// Checks that `number` has the form of an account number as the account
/// library writes it: four groups of four symbols, upper case, with one space
/// between two groups, 19 characters in all. The symbols are digits and the
/// letters of the alphabet of the library, which has no `I`, `L`, `O` or `U`.
fn assert_account_number_form(number: &str) {
    const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let groups: Vec<&str> = number.split(' ').collect();
    assert_eq!(number.len(), 19, "the length of the number");
    assert_eq!(groups.len(), 4, "the groups of the number");
    for group in groups {
        assert_eq!(group.len(), 4, "the length of a group");
        assert!(
            group.chars().all(|symbol| ALPHABET.contains(symbol)),
            "a symbol outside the alphabet"
        );
    }
}

/// A character no new password can hold (private use), at the seventh place
/// of a password that is long enough otherwise.
const PASSWORD_WITH_A_REFUSED_CHARACTER: &str = "abcdef\u{E000}ghijklmnopqrstuvwx";

#[test]
fn a_new_password_with_a_character_it_cannot_hold_is_refused_with_its_place_and_changes_no_file() {
    let dir = folder();
    let backend = start(dir.path());
    let password = SecretText::from_field(PASSWORD_WITH_A_REFUSED_CHARACTER.to_owned());

    let refused = block_on(backend.set_password(password, LowerTierChoice::FollowSelection));

    let place = CharacterPlace::new(std::num::NonZeroUsize::MIN.saturating_add(6));
    assert_eq!(refused, Err(ProtectRefusal::PasswordCharacter(place)));
    assert_eq!(entries(dir.path()), Vec::<String>::new());
    backend.shut_down();
}

#[test]
fn a_new_password_below_the_floor_is_refused_as_too_short_and_changes_no_file() {
    let dir = folder();
    let backend = start(dir.path());
    let password = SecretText::from_field("fourteen chars".to_owned());
    let long_enough = SecretText::from_field(PASSWORD.to_owned());

    // The submit handler asks this before it hands a password on.
    assert_eq!(backend.broken_rule(&password), Some(BrokenRule::TooShort));
    assert_eq!(backend.broken_rule(&long_enough), None);
    let refused = block_on(backend.set_password(password, LowerTierChoice::FollowSelection));

    assert_eq!(refused, Err(ProtectRefusal::PasswordTooShort));
    assert_eq!(entries(dir.path()), Vec::<String>::new());
    backend.shut_down();
}

#[test]
fn starting_and_stopping_the_backend_touches_no_file() {
    let dir = folder();
    start(dir.path()).shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_folder_that_is_not_there_is_reported_and_not_made() {
    let dir = folder();
    let missing = dir.path().join("not-made");
    let backend = start(&missing);
    assert_eq!(
        block_on(backend.profile_start()),
        ProfileStart::FolderMissing
    );
    backend.shut_down();
    assert!(!missing.exists());
}

#[test]
fn an_empty_folder_can_take_a_new_account_and_the_question_writes_nothing() {
    let dir = folder();
    let backend = start(dir.path());
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_typed_text_that_is_no_node_is_refused_by_its_rule_before_any_node_is_asked() {
    let dir = folder();
    let backend = start(dir.path());
    let cases = [
        ("", NodeRefusal::Port),
        ("node.example.org", NodeRefusal::Port),
        ("node.example.org:port", NodeRefusal::Port),
        ("no spaces.example.org:2049", NodeRefusal::Name),
        ("/ip4/127.0.0.1/tcp/1", NodeRefusal::NoPeerId),
        (
            "/ip4/127.0.0.1/tcp/1/p2p/not-a-peer-id",
            NodeRefusal::Malformed,
        ),
    ];
    for (typed, expected) in cases {
        assert_eq!(
            block_on(backend.reach_node(&NodeEntry::typed(typed.to_owned()), None)),
            Err(expected),
            "{typed:?}"
        );
    }
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_port_nothing_listens_on_is_a_refused_connection_and_nothing_is_saved() {
    let dir = folder();
    let backend = start(dir.path());
    for typed in [NODE, "127.0.0.1:1"] {
        assert_eq!(
            block_on(backend.reach_node(&NodeEntry::typed(typed.to_owned()), None)),
            Err(NodeRefusal::ConnectionRefused),
            "{typed:?}"
        );
    }
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_seed_is_shown_once_as_sixteen_groups_and_one_of_them_is_asked_back() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    assert_eq!(shown.displays, 1);
    assert_eq!(shown.groups.len(), 16);
    assert_eq!(shown.checks.len(), 16);
    assert!(shown.checks.iter().all(|check| check.len() == 1));
    for group in &shown.groups {
        assert_eq!(group.len(), 4);
        assert!(
            group
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }
    assert!((1..=16).contains(&shown.asked.number()));
    backend.shut_down();
    // A seed alone is no account: nothing is on disk.
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn the_asked_group_typed_back_matches() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    backend.shut_down();
}

#[test]
fn the_asked_group_typed_back_with_its_check_letter_matches() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    let answer = shown.right_answer_with_letter();
    assert_eq!(answer_shape(&answer), AnswerShape::WholeGroup);
    assert_eq!(backend.confirm_group(answer), Ok(GroupCheck::Matched));
    backend.shut_down();
}

#[test]
fn the_right_group_with_a_wrong_check_letter_is_a_mismatch_and_the_seed_is_gone() {
    // The shape is right, so the client sends it: the warning on the screen
    // covers it as it covers a wrong group.
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    let answer = shown.right_answer_with_a_wrong_letter();
    assert_eq!(answer_shape(&answer), AnswerShape::WholeGroup);
    assert_eq!(backend.confirm_group(answer), Ok(GroupCheck::Mismatch));
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Err(SeedFault::NoSeed)
    );
    backend.shut_down();
}

/// A person who slips types the right group with one character too few or too
/// many, or with a sign. The library takes each as a wrong answer and drops the
/// seed, so the shape rule has to hold it back.
#[test]
fn an_answer_the_shape_rule_holds_back_would_have_cost_the_seed() {
    let slips: [fn(&str, &str) -> String; 3] = [
        |group, _| group.chars().take(3).collect(),
        |group, check| format!("{group}{check}{check}"),
        |group, _| format!("{group}_"),
    ];
    let dir = folder();
    let backend = start(dir.path());
    for (place, slip) in slips.into_iter().enumerate() {
        let shown = reveal(&backend);
        let (group, check) = shown.asked_back();
        let answer = SecretText::from_field(slip(group, check));
        assert_eq!(answer_shape(&answer), AnswerShape::Malformed, "{place}");
        assert_eq!(
            backend.confirm_group(answer),
            Ok(GroupCheck::Mismatch),
            "{place}"
        );
        assert_eq!(
            backend.confirm_group(shown.right_answer()),
            Err(SeedFault::NoSeed),
            "{place}"
        );
    }
    backend.shut_down();
}

#[test]
fn a_wrong_group_is_a_mismatch_and_the_seed_is_gone() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.wrong_answer()),
        Ok(GroupCheck::Mismatch)
    );
    // Not even the right group brings that seed back.
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Err(SeedFault::NoSeed)
    );
    assert_eq!(
        block_on(backend.create_profile(LowerTierChoice::FollowSelection)),
        Err(CreateFault::NotConfirmed)
    );
    backend.shut_down();
}

#[test]
fn a_check_without_a_seed_is_refused() {
    let dir = folder();
    let backend = start(dir.path());
    assert_eq!(
        backend.confirm_group(SecretText::from_field("abcd".to_owned())),
        Err(SeedFault::NoSeed)
    );
    backend.shut_down();
}

/// A seed of the library as a person writes it down.
fn a_written_seed(backend: &SdkFirstRunBackend) -> String {
    written(&reveal(backend))
}

/// The seed `shown` as a person writes it down.
fn written(shown: &Shown) -> String {
    shown
        .groups
        .iter()
        .zip(&shown.checks)
        .map(|(group, check)| format!("{group}{check}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_seed_is_read_to_its_number_with_no_node_and_no_file_is_made() {
    let dir = folder();
    let backend = start(dir.path());
    let written = a_written_seed(&backend);
    let read = |text: String| block_on(backend.read_seed(SecretText::from_field(text)));
    let number = match read(written.clone()) {
        Ok(number) => number,
        Err(problem) => panic!("the seed is not taken: {problem:?}"),
    };
    assert_account_number_form(number.text());
    // With capital letters, with dashes and without the check letters it is the
    // same account.
    let plain: String = written
        .split(' ')
        .map(|group| group.chars().take(4).collect::<String>())
        .collect::<Vec<_>>()
        .join("-");
    for text in [written.to_uppercase(), plain] {
        assert_eq!(read(text).as_ref(), Ok(&number));
    }
    block_on(backend.discard_restore_seed());
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_refused_seed_says_where_and_holds_nothing() {
    let dir = folder();
    let backend = start(dir.path());
    let written = a_written_seed(&backend);
    let read = |text: String| block_on(backend.read_seed(SecretText::from_field(text)));
    assert!(read(written.clone()).is_ok());
    let refused = read(format!("ab!{}", &written[3..]));
    assert_eq!(
        refused,
        Err(SeedProblem::Character(CharacterPlace::new(
            std::num::NonZeroUsize::MIN.saturating_add(2)
        )))
    );
    // The seed before it is gone too, so no node is asked.
    assert_eq!(
        block_on(backend.find_account(&stored(NODE), LowerTierChoice::FollowSelection)),
        Err(FindFault::Unclassified)
    );
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_second_reveal_is_a_new_seed_and_the_first_one_is_gone() {
    let dir = folder();
    let backend = start(dir.path());
    let first = reveal(&backend);
    let second = reveal(&backend);
    assert_eq!(second.displays, 1);
    assert_ne!(first.groups, second.groups);
    assert_eq!(
        backend.confirm_group(second.right_answer()),
        Ok(GroupCheck::Matched)
    );
    backend.shut_down();
}

#[test]
fn a_dropped_seed_cannot_be_confirmed_or_made_into_an_account() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    backend.discard_seed();
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Err(SeedFault::NoSeed)
    );
    // Also after its group matched.
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    backend.discard_seed();
    assert_eq!(
        block_on(backend.create_profile(LowerTierChoice::FollowSelection)),
        Err(CreateFault::NotConfirmed)
    );
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_cancelled_setup_holds_no_seed() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    block_on(backend.cancel());
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Err(SeedFault::NoSeed)
    );
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    block_on(backend.cancel());
    assert_eq!(
        block_on(backend.create_profile(LowerTierChoice::FollowSelection)),
        Err(CreateFault::NotConfirmed)
    );
    backend.shut_down();
}

#[test]
fn no_account_is_made_without_a_matched_group() {
    let dir = folder();
    let backend = start(dir.path());
    assert_eq!(
        block_on(backend.create_profile(LowerTierChoice::FollowSelection)),
        Err(CreateFault::NotConfirmed)
    );
    // A shown seed that was not checked is not enough.
    let _shown = reveal(&backend);
    assert_eq!(
        block_on(backend.create_profile(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)),
        Err(CreateFault::NotConfirmed)
    );
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_step_whose_earlier_step_did_not_happen_gives_the_generic_state_and_no_guess() {
    let dir = folder();
    let backend = start(dir.path());
    let node = node_of();
    assert_eq!(
        block_on(backend.publish(&node)),
        Err(PublishFailure::UNKNOWN)
    );
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    assert_eq!(
        block_on(backend.publish_display_name(&DisplayName::typed("Sam".to_owned()))),
        Err(NamesFault::Unclassified)
    );
    assert_eq!(
        block_on(backend.publish_username(
            &UsernameText::typed("sam".to_owned()),
            Findable::FullUsernameOnly
        )),
        Err(NamesFault::Unclassified.into())
    );
    block_on(backend.close_session());
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn a_password_is_checked_before_any_seed_and_the_check_makes_no_profile() {
    let dir = folder();
    let backend = start(dir.path());
    let _choice = protect(&backend);
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    backend.shut_down();
    assert!(!dir.path().join(PROFILE_DATABASE_FILE).exists());
}

#[test]
fn a_password_and_a_matched_group_make_a_profile_that_starts_no_session_without_a_node() {
    let dir = folder();
    let backend = start(dir.path());
    let choice = protect(&backend);
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    let created = block_on(backend.create_profile(choice));
    assert!(
        matches!(created, Ok(Tier::SystemLogin | Tier::PasswordOnly)),
        "{created:?}"
    );
    assert!(dir.path().join(PROFILE_DATABASE_FILE).exists());
    // The seed is used up: a second creation has nothing to make.
    assert_eq!(
        block_on(backend.create_profile(choice)),
        Err(CreateFault::NotConfirmed)
    );
    // Nothing listens on the port of the address: a typed state, no guess.
    let node = node_of();
    // A node that did not answer is a fault before anything is signed: the
    // identity is kept able to publish, here or at another node.
    let not_signed = Err(PublishFailure {
        fault: PublishFault::Unreachable,
        left: AfterPublish::CanPublish,
    });
    assert_eq!(block_on(backend.publish(&node)), not_signed);
    assert_eq!(block_on(backend.publish(&node)), not_signed);
    // No node confirmed the account: it starts no session and has no number.
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    backend.shut_down();

    // The folder is taken now, for this backend and for a new one.
    let later = start(dir.path());
    assert_eq!(
        block_on(later.profile_start()),
        ProfileStart::ProfileExists { tier: created.ok() }
    );
    let again = SecretText::from_field(PASSWORD.to_owned());
    assert_eq!(
        block_on(later.set_password(again, LowerTierChoice::FollowSelection)),
        Err(ProtectRefusal::ProfileExists)
    );
    later.shut_down();
}

#[test]
fn a_confirmed_account_opens_with_the_password_the_backend_kept_and_has_a_number() {
    let dir = folder();
    let backend = start(dir.path());
    let choice = protect(&backend);
    make_account_that(dir.path(), choice, Reached::Confirmed);
    let number = match block_on(backend.open_session()) {
        Ok(number) => number,
        Err(fault) => panic!("the account does not open: {fault:?}"),
    };
    assert_account_number_form(number.text());
    block_on(backend.close_session());
    backend.shut_down();
}

/// A creation that stopped after its key file and before its database was
/// moved into place made no profile. The folder says so before any password:
/// the launch check reads it as one that takes a new account, and the next
/// creation clears what the stopped one left.
#[test]
fn a_creation_that_stopped_before_its_database_was_in_place_is_offered_a_fresh_start() {
    let dir = folder();
    make_account(dir.path());
    put_the_database_back_to_its_staging_name(dir.path());

    let later = start(dir.path());
    // The unlock and the look at the folder tell this leftover by one rule.
    let unlocked = unlock_with(&later, PASSWORD, UnlockPolicy::Checked);
    assert!(matches!(unlocked, Err(UnlockFault::IncompleteCreation)));
    // Every look at the folder says it, the first and the ones after "Back".
    for _ in 0..2 {
        assert_eq!(block_on(later.profile_start()), ProfileStart::Fresh);
    }
    let choice = protect(&later);
    let shown = reveal(&later);
    assert_eq!(
        later.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    assert!(block_on(later.create_profile(choice)).is_ok());
    later.shut_down();
    assert!(dir.path().join(PROFILE_DATABASE_FILE).exists());
    assert!(
        !dir.path()
            .join(format!("{PROFILE_DATABASE_FILE}.creating"))
            .exists(),
        "the staging database of the stopped creation is gone"
    );
}

/// The key file of the profile in `dir`.
fn key_file(dir: &Path) -> PathBuf {
    dir.join(format!("{PROFILE_DATABASE_FILE}.rootkey"))
}

/// The bytes of every file in `dir`, by name.
fn all_bytes(dir: &Path) -> Vec<(String, Vec<u8>)> {
    entries(dir)
        .into_iter()
        .map(
            |name| match pigeon_test_support::files::read(dir.join(&name)) {
                Ok(bytes) => (name, bytes),
                Err(error) => panic!("{name} is not read: {error}"),
            },
        )
        .collect()
}

/// The bytes of the file `path`, or `None` when it is not there.
#[track_caller]
fn bytes_of(path: &Path) -> Option<Vec<u8>> {
    match pigeon_test_support::files::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("{} is not read: {error}", path.display()),
    }
}

/// Removes the file `path`, which must be there.
#[track_caller]
fn take_away(path: &Path) {
    if let Err(error) = pigeon_test_support::files::remove_file(path) {
        panic!("{} is not removed: {error}", path.display());
    }
}

#[test]
fn a_key_file_alone_is_asked_about_and_goes_only_by_the_call_that_deletes_it() {
    let dir = folder();
    make_account(dir.path());
    take_away(&dir.path().join(PROFILE_DATABASE_FILE));
    if let Err(error) = pigeon_test_support::files::write(dir.path().join("notes.txt"), b"mine") {
        panic!("the other file is not written: {error}");
    }

    let backend = start(dir.path());
    let mut before = all_bytes(dir.path());
    assert_eq!(
        block_on(backend.profile_start()),
        ProfileStart::KeyFileAlone
    );
    assert_eq!(all_bytes(dir.path()), before, "the look changes nothing");
    assert_eq!(block_on(backend.delete_remains()), Ok(()));
    before.retain(|(name, _)| dir.path().join(name) != key_file(dir.path()));
    assert_eq!(all_bytes(dir.path()), before, "only the key file goes");
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    backend.shut_down();
    // The folder takes a new account.
    make_account(dir.path());
}

#[test]
fn a_database_that_comes_back_during_the_deletion_keeps_its_bytes() {
    const ROUNDS: u32 = 60;
    let account = folder();
    make_account(account.path());
    let messages = bytes_of(&account.path().join(PROFILE_DATABASE_FILE));
    let key = bytes_of(&key_file(account.path()));
    let (dir, elsewhere) = (folder(), folder());
    let there = dir.path().join(PROFILE_DATABASE_FILE);
    let away = elsewhere.path().join(PROFILE_DATABASE_FILE);
    let move_file = |from: &Path, to: &Path| {
        if let Err(error) = pigeon_test_support::files::rename(from, to) {
            panic!("{} is not moved: {error}", from.display());
        }
    };
    let backend = start(dir.path());
    let mut one_deletion = Duration::ZERO;
    let mut lost = Vec::new();
    // Round 0 measures a deletion; the others spread the move over that time.
    for round in 0..=ROUNDS {
        for name in entries(account.path()) {
            let (from, to) = (account.path().join(&name), dir.path().join(&name));
            if let Err(error) = pigeon_test_support::files::copy(from, to) {
                panic!("{name} is not copied: {error}");
            }
        }
        move_file(&there, &away);
        let started = Instant::now();
        let answer = std::thread::scope(|scope| {
            if round > 0 {
                scope.spawn(|| {
                    while started.elapsed() < one_deletion * round / ROUNDS {
                        std::hint::spin_loop();
                    }
                    move_file(&away, &there);
                });
            }
            block_on(backend.delete_remains())
        });
        if round == 0 {
            one_deletion = started.elapsed();
            assert_eq!(answer, Ok(()));
            assert!(!key_file(dir.path()).exists());
            move_file(&away, &there);
        }
        if bytes_of(&there) != messages {
            lost.push((round, answer));
        }
        if answer == Err(RemainsFault::NotAlone) {
            assert_eq!(bytes_of(&key_file(dir.path())), key, "round {round}");
        }
    }
    assert!(lost.is_empty(), "the messages file went: {lost:?}");
    backend.shut_down();
}

#[test]
fn a_database_there_is_never_deleted() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    let not_alone = Err(RemainsFault::NotAlone);
    // A whole profile, which `Profile::remove_in` would remove unasked.
    let before = all_bytes(dir.path());
    assert_eq!(block_on(backend.delete_remains()), not_alone);
    assert_eq!(all_bytes(dir.path()), before);
    // A database beside a key file that this version cannot use.
    let whole = key_file(dir.path());
    if let Err(error) = pigeon_test_support::files::write(&whole, b"of another version") {
        panic!("the key file is not written: {error}");
    }
    let before = all_bytes(dir.path());
    assert_eq!(
        block_on(backend.profile_start()),
        ProfileStart::UnusableKeyFile
    );
    assert_eq!(block_on(backend.delete_remains()), not_alone);
    assert_eq!(all_bytes(dir.path()), before);
    backend.shut_down();
}

#[test]
fn a_database_with_no_key_file_is_named_before_a_new_account_and_no_file_changes() {
    let dir = folder();
    make_account(dir.path());
    let kept = dir.path().join("kept");
    if let Err(error) = pigeon_test_support::files::rename(key_file(dir.path()), &kept) {
        panic!("the key file does not move: {error}");
    }
    let backend = start(dir.path());
    let before = all_bytes(dir.path());
    assert_eq!(
        block_on(backend.profile_start()),
        ProfileStart::DatabaseAlone
    );
    assert_eq!(
        block_on(backend.delete_remains()),
        Err(RemainsFault::NotAlone)
    );
    assert_eq!(all_bytes(dir.path()), before);
    // The page says to put the key file back: then the account opens.
    if let Err(error) = pigeon_test_support::files::rename(&kept, key_file(dir.path())) {
        panic!("the key file does not move back: {error}");
    }
    assert!(matches!(
        block_on(backend.profile_start()),
        ProfileStart::ProfileExists { .. }
    ));
    unlock_never_signed(&backend);
    backend.shut_down();
}

/// Leaves in `dir` what a creation that stopped before its rename leaves: the
/// key file beside the staging database of its own creation.
fn put_the_database_back_to_its_staging_name(dir: &Path) {
    let database = dir.join(PROFILE_DATABASE_FILE);
    let staging = dir.join(format!("{PROFILE_DATABASE_FILE}.creating"));
    if let Err(error) = pigeon_test_support::files::rename(&database, &staging) {
        panic!("the database does not move to its staging name: {error}");
    }
}

/// Gives the key file in `dir` the second name that its creation leaves when
/// the temporary was not removed.
fn leave_the_temporary_of_the_key_file(dir: &Path) {
    let key_file = dir.join(format!("{PROFILE_DATABASE_FILE}.rootkey"));
    let temporary = dir.join(format!("{PROFILE_DATABASE_FILE}.rootkey.tmp-0"));
    if let Err(error) = pigeon_test_support::files::hard_link(&key_file, &temporary) {
        panic!("the key file gets no second name: {error}");
    }
}

/// The folder `dir`, judged and held as a start of the app does it.
fn judged_and_held(dir: &Path) -> start_folder::StartFolder {
    match start_folder::open(dir) {
        Ok(held) => held,
        Err(refusal) => panic!("the start was refused: {refusal:?}"),
    }
}

/// The account number that the account in `dir` shows, opened the way the app
/// starts: the folder is judged and held first.
fn number_after_a_start(dir: &Path) -> String {
    let held = judged_and_held(dir);
    let backend = start(held.path());
    let number = match unlock_with(&backend, PASSWORD, UnlockPolicy::Checked) {
        Ok(unlocked) => unlocked.account_number.text().to_owned(),
        Err(fault) => panic!("the account does not open: {fault:?}"),
    };
    backend.shut_down();
    number
}

#[test]
fn an_account_whose_key_file_kept_its_temporary_opens_whole_at_the_next_start() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let number = number_after_a_start(dir.path());
    leave_the_temporary_of_the_key_file(dir.path());

    assert_eq!(number_after_a_start(dir.path()), number);
}

/// The database gets its place only after the temporary went, so a setup that
/// ended between the two made no account. The start is not refused, and the
/// person can make the account.
#[test]
fn a_setup_that_ended_before_its_temporary_went_does_not_block_a_new_one() {
    let dir = folder();
    make_account(dir.path());
    put_the_database_back_to_its_staging_name(dir.path());
    leave_the_temporary_of_the_key_file(dir.path());

    let held = judged_and_held(dir.path());
    let backend = start(held.path());
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    backend.shut_down();
    drop(held);

    make_account(dir.path());
    let held = judged_and_held(dir.path());
    let backend = start(held.path());
    unlock_never_signed(&backend);
    backend.shut_down();
}

/// Makes an account in `dir` under [`PASSWORD`] and stops its backend, as a
/// person who made the account and closed the app before any node took it: it
/// is never signed. Gives its protection.
fn make_account(dir: &Path) -> Tier {
    let backend = start(dir);
    let choice = protect(&backend);
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    let tier = match block_on(backend.create_profile(choice)) {
        Ok(tier) => tier,
        Err(fault) => panic!("no account was made: {fault:?}"),
    };
    backend.shut_down();
    tier
}

/// Makes an account in `dir` under [`PASSWORD`] whose first publication came
/// as far as `reached`, and closes it. Gives its protection.
fn make_account_that(dir: &Path, choice: LowerTierChoice, reached: Reached) -> Tier {
    block_on(accounts::make(dir, PASSWORD, choice, NODE, reached))
}

/// Makes an account in `dir` under [`PASSWORD`] that a node confirmed, with
/// the protection choice of the password step, and closes it. Gives its
/// protection.
fn make_confirmed_account(dir: &Path) -> Tier {
    let backend = start(dir);
    let choice = protect(&backend);
    backend.shut_down();
    make_account_that(dir, choice, Reached::Confirmed)
}

/// What the library reads of the first publication of the account in `dir`:
/// `None` when a node confirmed it.
fn unfinished_state(dir: &Path) -> Option<UnfinishedState> {
    let opened = OpenedAccount::open_in(
        &dir.join(PROFILE_DATABASE_FILE),
        PASSWORD.as_bytes(),
        &no_key_store(),
        None,
    );
    match opened {
        Ok(OpenedAccount::Confirmed(_)) => None,
        Ok(OpenedAccount::Unfinished(profile)) => Some(profile.state().clone()),
        Ok(OpenedAccount::RestoreKeysNotPublished) => panic!("no test restores an account"),
        Err(error) => panic!("the account does not open: {error}"),
    }
}

#[test]
fn a_publication_leaves_the_state_it_reached_in_the_folder() {
    let not_confirmed = Some(UnfinishedState::Unconfirmed {
        node_address: NODE.to_owned(),
    });
    let cases = [
        (Reached::NeverSigned, Some(UnfinishedState::NotSigned)),
        (Reached::NotConfirmed { answered: 0 }, not_confirmed.clone()),
        (
            Reached::NotConfirmed {
                answered: FIRST_PUBLICATION_REQUESTS - 1,
            },
            not_confirmed,
        ),
        (Reached::Confirmed, None),
    ];
    for (reached, expected) in cases {
        let dir = folder();
        let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
        make_account_that(dir.path(), choice, reached);
        assert_eq!(unfinished_state(dir.path()), expected, "{reached:?}");
    }
}

#[test]
fn an_account_no_node_confirmed_starts_no_session_after_a_restart_and_names_its_node() {
    let dir = folder();
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    make_account_that(dir.path(), choice, Reached::NotConfirmed { answered: 0 });
    let before = snapshot(dir.path());
    let backend = start_with_no_raise(dir.path());
    unlock_not_confirmed(&backend);
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    assert_eq!(
        block_on(backend.open_unlocked(&node_of())),
        Err(OpenAppFault::Unclassified)
    );
    // Nothing listens on the port of the node: the account stays as it was,
    // held, and the send can be asked for again.
    for _ in 0..2 {
        assert_eq!(
            block_on(backend.send_again(&node_of())),
            Err(SendAgainFault::NotConfirmed(PublishFault::Unreachable))
        );
    }
    backend.shut_down();
    assert_eq!(
        changed_since(&before, dir.path()),
        Vec::<String>::new(),
        "a send that reached no node wrote no file"
    );
}

/// Another address of the node of [`NODE`]: the same peer id.
const SAME_NODE: &str =
    "/ip4/127.0.0.2/tcp/2/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// An address of another node than the one of [`NODE`].
const OTHER_NODE: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";

/// A clock that reads one second before 1970, so no record can be dated.
struct BeforeTheEpoch;

impl Clock for BeforeTheEpoch {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH - Duration::from_secs(1)
    }
}

/// A backend for `dir` that publishes to `directories` at the time of `clock`.
fn start_over<D: DirectoryConnector + Clone + Send + 'static>(
    dir: &Path,
    directories: &D,
    clock: Arc<dyn Clock>,
) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start_with_directories(
        dir.to_path_buf(),
        no_key_store,
        directories.clone(),
        clock,
    ) {
        Ok(backend) => backend,
        Err(error) => panic!("the backend does not start: {error}"),
    }
}

/// Makes an account with `backend` up to its publication. Gives its
/// protection.
fn create_with(backend: &SdkFirstRunBackend) -> Tier {
    let choice = protect(backend);
    let shown = reveal(backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    match block_on(backend.create_profile(choice)) {
        Ok(tier) => tier,
        Err(fault) => panic!("no account was made: {fault:?}"),
    }
}

/// Unlocks the account of `backend`, which must be found signed for the node
/// of [`NODE`] and not confirmed.
fn unlock_not_confirmed(backend: &SdkFirstRunBackend) {
    unlock_unfinished(backend, &not_confirmed());
}

/// The state of an account that the node of [`NODE`] did not confirm.
fn not_confirmed() -> Unfinished {
    Unfinished::NotConfirmed { node: node_of() }
}

/// Opens the session of the account of `backend` and closes it.
fn assert_a_session_opens(backend: &SdkFirstRunBackend) {
    match block_on(backend.open_session()) {
        Ok(number) => assert_account_number_form(number.text()),
        Err(fault) => panic!("the account does not open: {fault:?}"),
    }
    block_on(backend.close_session());
}

#[test]
fn a_first_send_that_was_lost_is_sent_again_in_the_same_run_and_the_account_opens() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::SilentAfter(0));
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    let tier = create_with(&backend);
    assert_eq!(
        block_on(backend.publish(&node_of())),
        Err(PublishFailure {
            fault: PublishFault::Unreachable,
            left: AfterPublish::Unfinished(not_confirmed()),
        })
    );
    // Nothing opens before the node confirms, and nothing is sent by itself.
    let dials = directories.dials();
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    directories.now(Answers::All);
    assert_eq!(directories.dials(), dials);
    assert_eq!(block_on(backend.send_again(&node_of())), Ok(tier));
    assert_a_session_opens(&backend);
    backend.shut_down();

    // The next start opens it as a normal account.
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

#[test]
fn a_failed_publication_in_this_run_drops_the_password() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::SilentAfter(0));
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    create_with(&backend);
    assert!(block_on(backend.publish(&node_of())).is_err());
    block_on(backend.close_unlocked());

    // Another instance gets the account confirmed, so a password that was
    // still kept would open it.
    directories.now(Answers::All);
    let other = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_not_confirmed(&other);
    assert!(block_on(other.send_again(&node_of())).is_ok());
    other.shut_down();
    assert_eq!(unfinished_state(dir.path()), None);

    // The same try again finds no password, so the answer leads to the unlock,
    // and there the password says what the account is.
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    unlock_open(&backend);
    backend.shut_down();
}

#[test]
fn a_publication_whose_keep_failed_reads_never_signed() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::All);
    let backend = start_over(dir.path(), &directories, Arc::new(BeforeTheEpoch));
    create_with(&backend);
    // The one signature of the creation is spent and nothing was kept.
    assert_eq!(
        block_on(backend.publish(&node_of())),
        Err(PublishFailure {
            fault: PublishFault::Unclassified,
            left: AfterPublish::Unfinished(Unfinished::NeverSigned),
        })
    );
    assert_eq!(
        block_on(backend.send_again(&node_of())),
        Err(SendAgainFault::NeverSigned)
    );
    backend.shut_down();
    assert_eq!(
        unfinished_state(dir.path()),
        Some(UnfinishedState::NotSigned)
    );
}

#[test]
fn a_node_that_takes_no_new_account_is_named_as_closed_at_the_first_send() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::Refuses(ErrorCode::RegistrationClosed));
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    create_with(&backend);
    assert_eq!(
        block_on(backend.publish(&node_of())),
        Err(PublishFailure {
            fault: PublishFault::RegistrationClosed,
            left: AfterPublish::Unfinished(not_confirmed()),
        })
    );
    backend.shut_down();
}

#[test]
fn a_node_with_no_room_for_accounts_is_named_as_full_at_the_first_send() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::Refuses(ErrorCode::QuotaExceeded));
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    create_with(&backend);
    assert_eq!(
        block_on(backend.publish(&node_of())),
        Err(PublishFailure {
            fault: PublishFault::NodeFull,
            left: AfterPublish::Unfinished(not_confirmed()),
        })
    );
    backend.shut_down();
}

#[test]
fn each_failed_send_after_a_restart_names_its_cause_and_the_account_can_be_sent_again() {
    let dir = folder();
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    let tier = make_account_that(dir.path(), choice, Reached::NotConfirmed { answered: 0 });
    let directories = MemoryDirectories::new(Answers::NoConnection);
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_not_confirmed(&backend);
    assert_eq!(directories.dials(), 0, "an unlock sends nothing");
    for (answers, fault) in [
        (Answers::NoConnection, PublishFault::Unreachable),
        (Answers::AnotherNode, PublishFault::Unreachable),
        (Answers::SilentAfter(0), PublishFault::Unreachable),
        (
            Answers::SilentAfter(FIRST_PUBLICATION_REQUESTS - 1),
            PublishFault::Unreachable,
        ),
        (Answers::Refuses(ErrorCode::Invalid), PublishFault::Refused),
        (
            Answers::Refuses(ErrorCode::RegistrationClosed),
            PublishFault::RegistrationClosed,
        ),
        (
            Answers::Refuses(ErrorCode::QuotaExceeded),
            PublishFault::NodeFull,
        ),
        (Answers::OtherRecords, PublishFault::NotServedBack),
    ] {
        directories.now(answers);
        assert_eq!(
            block_on(backend.send_again(&node_of())),
            Err(SendAgainFault::NotConfirmed(fault)),
            "{answers:?}"
        );
        assert_eq!(
            block_on(backend.open_session()),
            Err(SessionFault::PasswordGone),
            "{answers:?}"
        );
    }

    // Another node is refused before any dial, whatever it would answer.
    directories.now(Answers::All);
    let dials = directories.dials();
    let refused = block_on(backend.send_again(&stored(OTHER_NODE)));
    assert_eq!(
        refused,
        Err(SendAgainFault::NotConfirmed(PublishFault::Unreachable))
    );
    assert_eq!(directories.dials(), dials);

    // Another address of the same node is accepted.
    assert_eq!(block_on(backend.send_again(&stored(SAME_NODE))), Ok(tier));
    assert_a_session_opens(&backend);
    backend.shut_down();
}

/// The file the damage of [`a_damaged_account_opens_nothing_and_frees_the_lock`]
/// writes over starts here: behind the first page, whose reading is the check
/// of the password.
const FIRST_PAGE: usize = 4096;

#[test]
fn a_damaged_account_opens_nothing_and_frees_the_lock() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let database = dir.path().join(PROFILE_DATABASE_FILE);
    let Ok(whole) = pigeon_test_support::files::read(&database) else {
        panic!("the database cannot be read");
    };
    let mut damaged = whole.clone();
    for byte in &mut damaged[FIRST_PAGE..] {
        *byte ^= 0x55;
    }
    write(&database, &damaged);
    let backend = start(dir.path());
    let refused = unlock_with(&backend, PASSWORD, UnlockPolicy::Checked);
    assert_eq!(refused, Err(UnlockFault::Stopped(OpenStop::Files)));
    assert_eq!(
        block_on(backend.open_unlocked(&node_of())),
        Err(OpenAppFault::Unclassified)
    );
    // The lock is free: the whole file opens again in the same backend.
    write(&database, &whole);
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    backend.shut_down();
}

/// Writes `bytes` to the file at `path`.
fn write(path: &Path, bytes: &[u8]) {
    if let Err(error) = pigeon_test_support::files::write(path, bytes) {
        panic!("the file cannot be written: {error}");
    }
}

/// `address` in the stored form.
fn stored(address: &str) -> NodeAddress {
    match stored_node(address) {
        Ok(node) => node,
        Err(refusal) => panic!("the node address was refused: {refusal:?}"),
    }
}

/// The node address of these tests, in the stored form.
fn node_of() -> NodeAddress {
    stored(NODE)
}

/// Unlocks the account of `backend` with `password`.
fn unlock_with(
    backend: &SdkFirstRunBackend,
    password: &str,
    policy: UnlockPolicy,
) -> Result<Unlocked, UnlockFault> {
    match block_on(backend.unlock(SecretText::from_field(password.to_owned()), policy)) {
        Ok(UnlockAnswer::Opened(unlocked)) => Ok(unlocked),
        Ok(UnlockAnswer::Unfinished { found, .. }) => {
            panic!("the account is not finished: {found:?}")
        }
        Ok(other @ (UnlockAnswer::Removed { .. } | UnlockAnswer::NotRead(_, _))) => {
            panic!("the device does not belong to the account: {other:?}")
        }
        Ok(UnlockAnswer::RestoreStopped { .. }) => panic!("the account is a stopped restore"),
        Err(fault) => Err(fault),
    }
}

/// Unlocks the account of `backend`, which must be found never signed.
fn unlock_never_signed(backend: &SdkFirstRunBackend) {
    unlock_unfinished(backend, &Unfinished::NeverSigned);
}

/// Unlocks the account of `backend`, which must be found unfinished in the
/// state `expected`, with the protection its key file names.
fn unlock_unfinished(backend: &SdkFirstRunBackend, expected: &Unfinished) {
    let named = block_on(backend.profile_start());
    let password = SecretText::from_field(PASSWORD.to_owned());
    match block_on(backend.unlock(password, UnlockPolicy::Checked)) {
        Ok(UnlockAnswer::Unfinished { found, tier }) => {
            assert_eq!(found, *expected);
            assert_eq!(named, ProfileStart::ProfileExists { tier: Some(tier) });
        }
        other => panic!("not an unfinished account: {other:?}"),
    }
}

#[test]
fn a_never_signed_account_starts_no_session_after_a_restart() {
    let dir = folder();
    make_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start_with_no_raise(dir.path());
    unlock_never_signed(&backend);
    // Nothing is open: no session, nothing for the app, nothing to publish.
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    assert_eq!(
        block_on(backend.open_unlocked(&node_of())),
        Err(OpenAppFault::Unclassified),
    );
    assert_eq!(
        block_on(backend.publish_display_name(&DisplayName::typed("Ada".to_owned()))),
        Err(NamesFault::Unclassified)
    );
    // There is nothing to send, and asking for it changes nothing.
    assert_eq!(
        block_on(backend.send_again(&node_of())),
        Err(SendAgainFault::NeverSigned)
    );
    backend.shut_down();
    assert_eq!(
        changed_since(&before, dir.path()),
        Vec::<String>::new(),
        "no file was removed or written"
    );
}

#[test]
fn a_new_account_in_the_folder_of_a_never_signed_one_opens() {
    let dir = folder();
    make_account(dir.path());
    let directories = MemoryDirectories::new(Answers::All);
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_never_signed(&backend);
    assert_eq!(block_on(backend.remove_unfinished()), Ok(()));
    assert!(
        !dir.path().join(PROFILE_DATABASE_FILE).exists(),
        "{:?}",
        entries(dir.path())
    );
    // The same backend goes on, as the app does: no restart, no other folder.
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    create_with(&backend);
    assert_eq!(block_on(backend.publish(&node_of())), Ok(()));
    assert_a_session_opens(&backend);
    backend.shut_down();

    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

#[test]
fn a_creation_that_signed_nothing_in_this_run_makes_room_for_a_new_account() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::All);
    let backend = start_over(dir.path(), &directories, Arc::new(BeforeTheEpoch));
    create_with(&backend);
    assert!(block_on(backend.publish(&node_of())).is_err());
    assert_eq!(block_on(backend.remove_unfinished()), Ok(()));
    create_with(&backend);
    backend.shut_down();
    assert_eq!(
        unfinished_state(dir.path()),
        Some(UnfinishedState::NotSigned)
    );
}

#[test]
fn an_account_that_was_signed_is_never_removed_and_its_password_opens_it_again() {
    let dir = folder();
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    make_account_that(dir.path(), choice, Reached::NotConfirmed { answered: 0 });
    let before = snapshot(dir.path());
    let backend = start_with_no_raise(dir.path());
    unlock_not_confirmed(&backend);
    // The screen of this account has no such button. The account library
    // refuses a call that comes all the same.
    assert_eq!(
        block_on(backend.remove_unfinished()),
        Err(Leftover::Account)
    );
    unlock_not_confirmed(&backend);
    backend.shut_down();
    assert_eq!(changed_since(&before, dir.path()), Vec::<String>::new());
}

#[test]
fn a_removal_with_no_unfinished_account_held_removes_nothing() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start_with_no_raise(dir.path());
    // Before the password, and with the open account of a normal unlock.
    assert_eq!(
        block_on(backend.remove_unfinished()),
        Err(Leftover::Account)
    );
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(
        block_on(backend.remove_unfinished()),
        Err(Leftover::Account)
    );
    block_on(backend.close_unlocked());
    for (name, _) in &before {
        assert!(entries(dir.path()).contains(name), "{name}");
    }
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    backend.shut_down();
}

#[test]
fn a_file_that_cannot_go_is_told_as_what_the_folder_still_holds() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    unlock_never_signed(&backend);
    let before = entries(dir.path());
    // No file goes from a folder that cannot be changed.
    let whole = permissions(dir.path());
    let mut fixed = whole.clone();
    fixed.set_readonly(true);
    set(dir.path(), fixed);
    let answer = block_on(backend.remove_unfinished());
    set(dir.path(), whole);
    assert_eq!(answer, Err(Leftover::Account));
    assert_eq!(entries(dir.path()), before);
    // The account is as it was: its password opens it, and it can go now.
    unlock_never_signed(&backend);
    assert_eq!(block_on(backend.remove_unfinished()), Ok(()));
    backend.shut_down();
}

#[test]
fn an_account_whose_records_cannot_be_read_is_kept() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    unlock_never_signed(&backend);
    let in_the_way = dir.path().join(format!("{PROFILE_DATABASE_FILE}-journal"));
    if let Err(error) = pigeon_test_support::files::create_dir(&in_the_way) {
        panic!("no folder can be put in the way: {error}");
    }
    write(&in_the_way.join("a-file"), b"");
    let before = entries(dir.path());
    assert_eq!(
        block_on(backend.remove_unfinished()),
        Err(Leftover::Account)
    );
    assert_eq!(entries(dir.path()), before);
    backend.shut_down();
}

// ---- the restore ---------------------------------------------------------------

/// The requests of a restore that are answered when the list of devices is
/// taken and read back, and nothing after it.
const UNTIL_THE_DEVICE_IS_LISTED: usize = 2;

/// Makes an account whose records `directories` holds, in a folder that is
/// gone after it. Its seed as a person writes it down, and its number.
fn an_account_on(directories: &MemoryDirectories) -> (String, String) {
    let dir = folder();
    let backend = start_over(dir.path(), directories, Arc::new(SystemClock));
    let choice = protect(&backend);
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    assert!(block_on(backend.create_profile(choice)).is_ok());
    assert!(block_on(backend.publish(&node_of())).is_ok());
    let number = match block_on(backend.open_session()) {
        Ok(number) => number.text().to_owned(),
        Err(fault) => panic!("the account does not open: {fault:?}"),
    };
    block_on(backend.close_session());
    backend.shut_down();
    (written(&shown), number)
}

/// Types `seed` and finds its account at the node of [`NODE`].
fn finds(backend: &SdkFirstRunBackend, seed: &str) {
    let read = block_on(backend.read_seed(SecretText::from_field(seed.to_owned())));
    assert!(read.is_ok(), "{read:?}");
    assert_eq!(
        block_on(
            backend.find_account(&node_of(), LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
        ),
        Ok(Lookup::Found)
    );
}

/// Restores the account that `backend` found.
#[track_caller]
fn assert_restores(backend: &SdkFirstRunBackend) {
    let answer = block_on(backend.restore());
    assert!(matches!(answer, Ok(RestoreEnd::Restored(_))), "{answer:?}");
}

/// The answer of a restore that failed with `fault` and left `left`.
const fn failed(fault: RestoreFault, left: RestoreLeft) -> Result<RestoreEnd, RestoreFailure> {
    Err(RestoreFailure { fault, left })
}

/// A node that does not answer, as the fault of a restore.
const UNREACHABLE: RestoreFault = RestoreFault::Node(FindFault::Unreachable);

/// A backend for `dir` whose restore stopped after the node listed the device,
/// with the directories it goes on with and the number of its account.
fn a_kept_restore(dir: &Path) -> (SdkFirstRunBackend, MemoryDirectories, String, String) {
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, number) = an_account_on(&directories);
    let backend = start_over(dir, &directories, Arc::new(SystemClock));
    protect(&backend);
    finds(&backend, &seed);
    directories.now(Answers::SilentAfter(UNTIL_THE_DEVICE_IS_LISTED));
    assert_eq!(
        block_on(backend.restore()),
        failed(UNREACHABLE, RestoreLeft::Kept)
    );
    directories.now(Answers::All);
    (backend, directories, seed, number)
}

/// Unlocks the account of `backend`, which must be found as a stopped restore.
fn unlock_stopped(backend: &SdkFirstRunBackend) {
    let password = SecretText::from_field(PASSWORD.to_owned());
    let answer = block_on(backend.unlock(password, UnlockPolicy::Checked));
    assert!(
        matches!(answer, Ok(UnlockAnswer::RestoreStopped { .. })),
        "{answer:?}"
    );
}

#[test]
fn an_account_is_restored_from_its_seed_with_its_own_number() {
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, number) = an_account_on(&directories);
    let dir = folder();
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    protect(&backend);
    finds(&backend, &seed);
    assert_eq!(entries(dir.path()), Vec::<String>::new());
    assert_restores(&backend);
    let opened = block_on(backend.open_session());
    assert_eq!(opened.map(|own| own.text().to_owned()), Ok(number));
    // The account that was found is used up.
    assert_eq!(
        block_on(backend.restore()),
        failed(RestoreFault::Unclassified, RestoreLeft::Kept)
    );
    backend.shut_down();
    // The next start opens it as a normal account.
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

#[test]
fn a_failed_restore_asks_the_disk_and_not_the_error_what_is_left() {
    // One error, before and after the list of devices left this computer.
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&directories);
    let dir = folder();
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    protect(&backend);
    finds(&backend, &seed);
    directories.now(Answers::NoConnection);
    assert_eq!(
        block_on(backend.restore()),
        failed(UNREACHABLE, RestoreLeft::Nothing)
    );
    // The lock file holds nothing, and the next profile uses it.
    assert_eq!(
        entries(dir.path()),
        [format!("{PROFILE_DATABASE_FILE}.lock")]
    );
    // The password is held: the seed is all that is typed again.
    directories.now(Answers::All);
    finds(&backend, &seed);
    directories.now(Answers::SilentAfter(0));
    assert_eq!(
        block_on(backend.restore()),
        failed(UNREACHABLE, RestoreLeft::Kept)
    );
    assert_ne!(entries(dir.path()), Vec::<String>::new());
    backend.shut_down();
}

/// A backend for `dir` whose restore stopped with `fault` at a node that does
/// `answers`, after that node listed the device. The first device of the account
/// then removed it. With the directories and the seed.
fn a_removed_restore_that_stopped(
    dir: &Path,
    answers: Answers,
    fault: RestoreFault,
) -> (SdkFirstRunBackend, MemoryDirectories, String) {
    let directories = MemoryDirectories::new(Answers::All);
    let first_folder = folder();
    let backend = start_over(dir, &directories, Arc::new(SystemClock));
    let choice = protect(&backend);
    let made = FirstDevice::make(first_folder.path(), PASSWORD, choice, NODE, &directories);
    let first = block_on(made);
    finds(&backend, &first.seed);
    directories.now(answers);
    assert_eq!(
        block_on(backend.restore()),
        failed(fault, RestoreLeft::Kept)
    );
    directories.now(Answers::All);
    assert_eq!(directories.listed_devices(), 2);
    block_on(first.remove_the_others(PASSWORD, NODE, &directories));
    assert_eq!(directories.listed_devices(), 1);
    (backend, directories, first.seed.clone())
}

/// As [`a_removed_restore_that_stopped`], with no key signed yet.
fn a_restore_the_first_device_removed(
    dir: &Path,
) -> (SdkFirstRunBackend, MemoryDirectories, String) {
    let answers = Answers::SilentAfter(UNTIL_THE_DEVICE_IS_LISTED);
    a_removed_restore_that_stopped(dir, answers, UNREACHABLE)
}

/// The question about a restore that can be given up for `cause`, with no
/// contact stored.
const fn can_give_up(cause: GiveUpCause) -> RestoreEnd {
    RestoreEnd::CanGiveUp(GiveUp { cause, contacts: 0 })
}

/// Gives the restore of `backend` up with `password`.
fn gives_up(backend: &SdkFirstRunBackend, password: &str) -> Result<RestoreEnd, GiveUpFault> {
    block_on(backend.give_up(SecretText::from_field(password.to_owned())))
}

/// The answer of a try to give a restore up when no question is open.
const NO_QUESTION: Result<RestoreEnd, GiveUpFault> = Err(GiveUpFault::Failed(RestoreFailure {
    fault: RestoreFault::Unclassified,
    left: RestoreLeft::Kept,
}));

#[test]
fn a_restore_whose_device_the_first_one_removed_is_deleted_after_the_question() {
    let dir = folder();
    let (backend, directories, seed) = a_restore_the_first_device_removed(dir.path());
    let before = entries(dir.path());
    // Nothing is deleted before the question.
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        Ok(can_give_up(GiveUpCause::DeviceRemoved))
    );
    // "Keep it" drops the account that was found, and with it the question.
    block_on(backend.discard_restore_seed());
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    // So does the way back to the unlock, and the next unlock finds the restore.
    finds(&backend, &seed);
    assert!(block_on(backend.restore()).is_ok());
    block_on(backend.cancel());
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    unlock_stopped(&backend);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        Ok(can_give_up(GiveUpCause::DeviceRemoved))
    );
    // A wrong password deletes nothing, and the question stays.
    assert_eq!(
        gives_up(&backend, "four other words typed here"),
        Err(GiveUpFault::Refused(UnlockFault::WrongPasswordOrFactor))
    );
    assert_eq!(entries(dir.path()), before);
    let dials = directories.dials();
    assert_eq!(
        gives_up(&backend, PASSWORD),
        Ok(RestoreEnd::Removed(RemovedBecause::Deleted))
    );
    // It asked no node, and the lock file holds nothing.
    assert_eq!(directories.dials(), dials);
    assert_eq!(
        entries(dir.path()),
        [format!("{PROFILE_DATABASE_FILE}.lock")]
    );
    // The seed still restores the account, in the same folder.
    finds(&backend, &seed);
    assert_restores(&backend);
    assert_eq!(directories.listed_devices(), 2);
    backend.shut_down();
}

#[test]
fn a_node_with_an_old_list_offers_no_deletion() {
    let dir = folder();
    let (backend, directories, seed) = a_restore_the_first_device_removed(dir.path());
    let before = entries(dir.path());
    // The list is older than this device: nothing says that it was removed.
    directories.now(Answers::FirstList);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        failed(RestoreFault::DeviceNotListed, RestoreLeft::Kept)
    );
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    // Another node showed the removal, so the profile knows it. The old list is
    // no proof of it.
    directories.now(Answers::All);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        Ok(can_give_up(GiveUpCause::DeviceRemoved))
    );
    block_on(backend.discard_restore_seed());
    directories.now(Answers::FirstList);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        failed(RestoreFault::RemovalNotShown, RestoreLeft::Kept)
    );
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    assert_eq!(entries(dir.path()), before);
    backend.shut_down();
}

#[test]
fn a_node_that_hides_the_removal_leads_to_no_other_question() {
    let dir = folder();
    // The publication began, so a stuck publication could be asked for too.
    let (backend, directories, seed) =
        a_removed_restore_that_stopped(dir.path(), Answers::BeyondWindow, RestoreFault::Stuck);
    let before = entries(dir.path());
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        Ok(can_give_up(GiveUpCause::DeviceRemoved))
    );
    // "Keep it", and then the offer of that screen at a node with the old list.
    block_on(backend.discard_restore_seed());
    directories.now(Answers::FirstList);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.ask_to_give_up(GiveUpCause::DeviceRemoved)),
        failed(RestoreFault::RemovalNotShown, RestoreLeft::Kept)
    );
    assert_eq!(gives_up(&backend, PASSWORD), NO_QUESTION);
    assert_eq!(entries(dir.path()), before);
    backend.shut_down();
}

/// A backend for `dir` with a restore whose last step the node refuses for good,
/// and the open question about it.
fn a_stuck_restore(dir: &Path) -> (SdkFirstRunBackend, MemoryDirectories, String) {
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&directories);
    let backend = start_over(dir, &directories, Arc::new(SystemClock));
    protect(&backend);
    directories.now(Answers::BeyondWindow);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.restore()),
        failed(RestoreFault::Stuck, RestoreLeft::Kept)
    );
    assert_eq!(directories.listed_devices(), 2);
    finds(&backend, &seed);
    assert_eq!(
        block_on(backend.ask_to_give_up(GiveUpCause::Stuck)),
        Ok(can_give_up(GiveUpCause::Stuck))
    );
    (backend, directories, seed)
}

#[test]
fn a_restore_the_node_refuses_for_good_is_given_up_after_the_question() {
    let dir = folder();
    let (backend, directories, seed) = a_stuck_restore(dir.path());
    assert_eq!(
        gives_up(&backend, "four other words typed here"),
        Err(GiveUpFault::Refused(UnlockFault::WrongPasswordOrFactor))
    );
    assert_eq!(directories.listed_devices(), 2);
    assert_eq!(
        gives_up(&backend, PASSWORD),
        Ok(RestoreEnd::Removed(RemovedBecause::GivenUp))
    );
    // The device is out of the account, and the lock file holds nothing.
    assert_eq!(directories.listed_devices(), 1);
    assert_eq!(
        entries(dir.path()),
        [format!("{PROFILE_DATABASE_FILE}.lock")]
    );
    directories.now(Answers::All);
    finds(&backend, &seed);
    assert_restores(&backend);
    backend.shut_down();
}

#[test]
fn a_stuck_restore_that_the_node_takes_after_all_is_restored_and_not_deleted() {
    let dir = folder();
    let (backend, directories, _) = a_stuck_restore(dir.path());
    directories.now(Answers::All);
    let answer = gives_up(&backend, PASSWORD);
    assert!(matches!(answer, Ok(RestoreEnd::Restored(_))), "{answer:?}");
    assert_eq!(directories.listed_devices(), 2);
    assert!(block_on(backend.open_session()).is_ok());
    backend.shut_down();
}

#[test]
fn a_disk_that_cannot_be_read_counts_as_a_kept_profile() {
    use std::os::unix::fs::PermissionsExt as _;
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&directories);
    let dir = folder();
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    protect(&backend);
    finds(&backend, &seed);
    let before = permissions(dir.path());
    set(dir.path(), std::fs::Permissions::from_mode(0o000));
    let answer = block_on(backend.restore());
    set(dir.path(), before);
    assert!(
        matches!(
            answer,
            Err(RestoreFailure {
                left: RestoreLeft::Kept,
                ..
            })
        ),
        "{answer:?}"
    );
    backend.shut_down();
}

#[test]
fn a_kept_restore_is_finished_in_the_same_run_without_the_password() {
    for stopped in [0, UNTIL_THE_DEVICE_IS_LISTED] {
        let directories = MemoryDirectories::new(Answers::All);
        let (seed, number) = an_account_on(&directories);
        let dir = folder();
        let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
        protect(&backend);
        finds(&backend, &seed);
        directories.now(Answers::SilentAfter(stopped));
        assert_eq!(
            block_on(backend.restore()),
            failed(UNREACHABLE, RestoreLeft::Kept),
            "{stopped}"
        );
        directories.now(Answers::All);
        finds(&backend, &seed);
        assert_restores(&backend);
        let opened = block_on(backend.open_session());
        assert_eq!(opened.map(|own| own.text().to_owned()), Ok(number));
        backend.shut_down();
    }
}

#[test]
fn a_kept_restore_is_named_at_the_next_unlock_and_finished_there() {
    let dir = folder();
    let (backend, directories, seed, number) = a_kept_restore(dir.path());
    backend.shut_down();
    let later = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_stopped(&later);
    // It opens no account, and the password stays for the call that ends it.
    assert_eq!(
        block_on(later.open_session()),
        Err(SessionFault::Unclassified)
    );
    finds(&later, &seed);
    assert_restores(&later);
    let opened = block_on(later.open_session());
    assert_eq!(opened.map(|own| own.text().to_owned()), Ok(number));
    later.shut_down();
}

#[test]
fn the_seed_of_another_account_finishes_no_restore() {
    let dir = folder();
    let (backend, directories, _, _) = a_kept_restore(dir.path());
    backend.shut_down();
    let other = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&other);
    drop(directories);
    let later = start_over(dir.path(), &other, Arc::new(SystemClock));
    unlock_stopped(&later);
    finds(&later, &seed);
    assert_eq!(
        block_on(later.restore()),
        failed(RestoreFault::OtherAccount, RestoreLeft::Kept)
    );
    later.shut_down();
}

#[test]
fn a_restore_that_was_finished_by_another_run_is_found_restored() {
    let dir = folder();
    let (backend, directories, seed, number) = a_kept_restore(dir.path());
    backend.shut_down();
    let first = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_stopped(&first);
    let second = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_stopped(&second);
    finds(&second, &seed);
    assert_restores(&second);
    second.shut_down();
    // The call of the first one is refused, and the folder says that the
    // account is whole.
    finds(&first, &seed);
    assert_restores(&first);
    let opened = block_on(first.open_session());
    assert_eq!(opened.map(|own| own.text().to_owned()), Ok(number));
    first.shut_down();
}

#[test]
fn a_whole_account_of_another_seed_is_not_told_as_restored() {
    let dir = folder();
    let (backend, directories, seed, _) = a_kept_restore(dir.path());
    backend.shut_down();
    let later = start_over(dir.path(), &directories, Arc::new(SystemClock));
    unlock_stopped(&later);
    // Another account under the same password takes the place of the restore.
    for name in entries(dir.path()) {
        if let Err(error) = pigeon_test_support::files::remove_file(dir.path().join(&name)) {
            panic!("{name} does not go: {error}");
        }
    }
    make_confirmed_account(dir.path());
    finds(&later, &seed);
    assert_eq!(
        block_on(later.restore()),
        failed(RestoreFault::OtherAccount, RestoreLeft::Kept)
    );
    later.shut_down();
}

#[test]
fn the_password_is_kept_for_an_unfinished_restore_and_for_no_other_fault() {
    let dir = folder();
    let (backend, directories, seed, _) = a_kept_restore(dir.path());
    backend.shut_down();
    let later = start_over(dir.path(), &directories, Arc::new(SystemClock));
    // A wrong password keeps nothing: there is no restore to end.
    assert_eq!(
        unlock_with(&later, "four other words typed here", UnlockPolicy::Checked),
        Err(UnlockFault::WrongPasswordOrFactor)
    );
    finds(&later, &seed);
    assert_eq!(
        block_on(later.restore()),
        failed(RestoreFault::Unclassified, RestoreLeft::Kept)
    );
    // The way back to the unlock drops the kept one.
    unlock_stopped(&later);
    block_on(later.cancel());
    finds(&later, &seed);
    assert_eq!(
        block_on(later.restore()),
        failed(RestoreFault::Unclassified, RestoreLeft::Kept)
    );
    // So does the next unlock, also one that is refused.
    unlock_stopped(&later);
    assert_eq!(
        unlock_with(&later, "four other words typed here", UnlockPolicy::Checked),
        Err(UnlockFault::WrongPasswordOrFactor)
    );
    finds(&later, &seed);
    assert_eq!(
        block_on(later.restore()),
        failed(RestoreFault::Unclassified, RestoreLeft::Kept)
    );
    // With it the restore ends.
    unlock_stopped(&later);
    finds(&later, &seed);
    assert_restores(&later);
    later.shut_down();
}

#[test]
fn a_restore_with_no_account_found_or_no_password_writes_nothing() {
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&directories);
    let dir = folder();
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    let nothing = || failed(RestoreFault::Unclassified, RestoreLeft::Nothing);
    protect(&backend);
    assert_eq!(block_on(backend.restore()), nothing());
    let read = block_on(backend.read_seed(SecretText::from_field(seed.clone())));
    assert!(read.is_ok(), "{read:?}");
    assert_eq!(block_on(backend.restore()), nothing());
    // "No, go back" drops the account that was found.
    finds(&backend, &seed);
    block_on(backend.discard_restore_seed());
    assert_eq!(block_on(backend.restore()), nothing());
    block_on(backend.cancel());
    finds(&backend, &seed);
    assert_eq!(block_on(backend.restore()), nothing());
    backend.shut_down();
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}

#[test]
fn an_account_that_came_into_the_folder_is_not_opened_by_a_restore() {
    let directories = MemoryDirectories::new(Answers::All);
    let (seed, _) = an_account_on(&directories);
    let dir = folder();
    let backend = start_over(dir.path(), &directories, Arc::new(SystemClock));
    protect(&backend);
    finds(&backend, &seed);
    make_confirmed_account(dir.path());
    let before = snapshot(dir.path());
    assert_eq!(
        block_on(backend.restore()),
        failed(RestoreFault::ProfileExists, RestoreLeft::Nothing)
    );
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::PasswordGone)
    );
    backend.shut_down();
    assert_eq!(changed_since(&before, dir.path()), Vec::<String>::new());
}

/// The permissions of the folder `dir`.
fn permissions(dir: &Path) -> std::fs::Permissions {
    match dir.metadata() {
        Ok(metadata) => metadata.permissions(),
        Err(error) => panic!("the folder has no permissions to read: {error}"),
    }
}

/// Gives the folder `dir` the permissions `wanted`.
fn set(dir: &Path, wanted: std::fs::Permissions) {
    if let Err(error) = pigeon_test_support::files::set_permissions(dir, wanted) {
        panic!("the permissions of the folder do not change: {error}");
    }
}

#[test]
fn a_held_profile_makes_a_second_unlock_busy() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    unlock_never_signed(&backend);
    assert_eq!(
        unlock_with(&backend, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::Busy)
    );
    // Another instance finds the lock of the folder taken.
    let other = start(dir.path());
    assert_eq!(
        unlock_with(&other, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::OpenElsewhere)
    );
    other.shut_down();
    backend.shut_down();
}

#[test]
fn closing_the_screen_frees_the_lock() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    let other = start(dir.path());
    // Cancel, the close of the unlocked account and the end of the backend.
    unlock_never_signed(&backend);
    block_on(backend.cancel());
    unlock_never_signed(&other);
    block_on(other.close_unlocked());
    unlock_never_signed(&backend);
    backend.shut_down();
    unlock_never_signed(&other);
    other.shut_down();
}

#[test]
fn a_send_with_no_account_held_asks_for_the_password_again() {
    let dir = folder();
    make_account(dir.path());
    let backend = start(dir.path());
    assert_eq!(
        block_on(backend.send_again(&node_of())),
        Err(SendAgainFault::Closed)
    );
    backend.shut_down();
}

/// Memory enough to open an account and too little to raise the cost of its
/// key: with more of it free, an unlock that succeeds may write the key file
/// again at a higher cost (ADR 0002 section 2.5.1).
const NO_RAISE_BYTES: u64 = 1 << 30;

/// The environment of an unlock on a computer with [`NO_RAISE_BYTES`] free.
fn no_raise() -> ProfileEnvironment {
    memory_of(NO_RAISE_BYTES)
}

/// A backend whose unlock never writes the key file again, for a test that
/// compares the files before and after an unlock.
fn start_with_no_raise(dir: &Path) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start_with_environment(dir.to_path_buf(), no_raise) {
        Ok(backend) => backend,
        Err(error) => panic!("the backend does not start: {error}"),
    }
}

/// The files of `dir` that are not as they were in `before`: written, made or
/// removed.
fn changed_since(before: &[(String, Vec<u8>)], dir: &Path) -> Vec<String> {
    let after = snapshot(dir);
    let mut names: Vec<String> = before
        .iter()
        .filter(|file| !after.contains(file))
        .chain(after.iter().filter(|file| !before.contains(file)))
        .map(|(name, _)| name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The node that a restore in the folder would write into the settings file.
const TAKEN_NODE: &str =
    "/ip4/127.0.0.1/tcp/2/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// Hands `event` to `flow` and performs what follows on `backend`, as the window
/// does.
fn go_on(flow: &mut FirstRun, backend: &Rc<SdkFirstRunBackend>, event: Event) {
    let Outcome::Moved(effect) = flow.apply(event) else {
        panic!("a press was refused at {:?}", flow.stage());
    };
    if effect != Effect::None {
        let backend: Rc<dyn FirstRunBackend> = Rc::<SdkFirstRunBackend>::clone(backend);
        let apply = |event| flow.apply(event);
        block_on(driver::run(apply, backend, effect, Carried::Nothing));
    }
}

/// Where a restore leads in the folder `dir`, from the start of the app. When
/// it goes on to a node, the person takes one, which writes the settings file.
fn restore_pressed_in(dir: &Path) -> Stage {
    let backend = Rc::new(start(dir));
    let mut flow = FirstRun::new();
    go_on(&mut flow, &backend, Event::Welcome(WelcomeEvent::Launched));
    let presses = match flow.stage() {
        Stage::Unlock(_) => vec![Event::Unlock(UnlockEvent::RestorePressed)],
        Stage::Welcome(Welcome::Folder(_)) => {
            vec![Event::Welcome(WelcomeEvent::Folder(
                FolderEvent::NewFolderPressed,
            ))]
        }
        _ => vec![
            Event::Welcome(WelcomeEvent::ExistingPressed),
            Event::Existing(ExistingEvent::RestorePressed),
        ],
    };
    for event in presses {
        go_on(&mut flow, &backend, event);
    }
    let led_to = flow.stage().clone();
    if matches!(led_to, Stage::Node(_)) {
        // No node answers here, so the write of the node step is made by hand.
        list_nodes(dir, &[NODE, TAKEN_NODE]);
    } else {
        go_on(
            &mut flow,
            &backend,
            Event::Restore(RestoreEvent::BackPressed),
        );
    }
    led_to
}

#[test]
fn an_old_folder_is_byte_for_byte_the_same_after_restore_is_pressed() {
    let whole = folder();
    make_confirmed_account(whole.path());
    let damaged = folder();
    make_confirmed_account(damaged.path());
    let key_file = damaged
        .path()
        .join(format!("{PROFILE_DATABASE_FILE}.rootkey"));
    write(&key_file, b"no key file");
    for (dir, damage) in [(&whole, false), (&damaged, true)] {
        list_nodes(dir.path(), &[NODE]);
        let before = snapshot(dir.path());
        assert!(settings_bytes(dir.path()).is_some());
        let led_to = restore_pressed_in(dir.path());
        assert_eq!(changed_since(&before, dir.path()), Vec::<String>::new());
        let Stage::Restore(Restore::NewFolder { from }) = led_to else {
            panic!("the restore goes on in this folder: {led_to:?}");
        };
        let expected = if damage {
            from == CameFrom::Folder(FolderPage::UnusableKeyFile)
        } else {
            matches!(from, CameFrom::Unlock(_))
        };
        assert!(expected, "{from:?}");
    }
    // The old account still opens with its own password.
    let backend = start(whole.path());
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    backend.shut_down();
}

#[test]
fn an_empty_folder_takes_the_restore() {
    let dir = folder();
    let led_to = restore_pressed_in(dir.path());
    assert!(matches!(led_to, Stage::Node(_)), "{led_to:?}");
    assert!(settings_bytes(dir.path()).is_some());
}

/// The name and the bytes of each file in `dir`.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    entries(dir)
        .into_iter()
        .map(|name| {
            let Ok(bytes) = pigeon_test_support::files::read(dir.join(&name)) else {
                panic!("a file of the folder cannot be read");
            };
            (name, bytes)
        })
        .collect()
}

#[test]
fn the_right_password_opens_the_account_that_is_in_the_folder() {
    let dir = folder();
    let tier = make_confirmed_account(dir.path());
    let backend = start(dir.path());
    // The label the key file claims is what the gate shows before the password.
    assert_eq!(
        block_on(backend.profile_start()),
        ProfileStart::ProfileExists { tier: Some(tier) }
    );
    let unlocked = match unlock_with(&backend, PASSWORD, UnlockPolicy::Checked) {
        Ok(unlocked) => unlocked,
        Err(fault) => panic!("the account does not open: {fault:?}"),
    };
    assert_account_number_form(unlocked.account_number.text());
    assert_eq!(unlocked.tier, tier);
    // A backend with no app behind it has nowhere to hand the account.
    assert_eq!(
        block_on(backend.open_unlocked(&node_of())),
        Err(OpenAppFault::Unclassified)
    );
    backend.shut_down();

    // The end of the backend closed the account: it opens again.
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

#[test]
fn a_wrong_password_opens_nothing_and_changes_no_file() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start(dir.path());
    assert_eq!(
        unlock_with(
            &backend,
            "not the password of this account",
            UnlockPolicy::Checked
        ),
        Err(UnlockFault::WrongPasswordOrFactor)
    );
    // Nothing is wiped, rewritten or counted against the person.
    assert_eq!(snapshot(dir.path()), before);
    // A refused attempt holds nothing: the right password opens afterwards.
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    backend.shut_down();
}

#[test]
fn try_anyway_has_no_effect_after_a_refusal_that_is_not_for_memory() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start(dir.path());
    // The password is wrong: the library gives no token for "Try anyway", so
    // the attempt that asks for one opens nothing, even with the right password.
    assert_eq!(
        unlock_with(
            &backend,
            "not the password of this account",
            UnlockPolicy::Checked
        ),
        Err(UnlockFault::WrongPasswordOrFactor)
    );
    assert_eq!(
        unlock_with(&backend, PASSWORD, UnlockPolicy::TryAnyway),
        Err(UnlockFault::Unclassified)
    );
    assert_eq!(snapshot(dir.path()), before);
    // Retry is the plain unlock, and it opens.
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    backend.shut_down();
}

/// The free memory the unlock sees in the tests of a short memory: less than
/// the derivation needs.
const FREE_BYTES: u64 = 100 << 20;

/// The environment on a computer with [`FREE_BYTES`] free, without a key store.
fn short_memory() -> ProfileEnvironment {
    memory_of(FREE_BYTES)
}

/// The environment of an unlock on a computer with `available` bytes free.
fn memory_of(available: u64) -> ProfileEnvironment {
    let reading = MemInfo {
        available,
        total: 16 << 30,
    };
    ProfileEnvironment::with_ports(
        Box::new(FixedMemory(reading)),
        Box::new(ManualMonotonicClock::stopped()),
    )
    .without_key_store()
}

/// A backend whose unlock sees [`FREE_BYTES`] of free memory.
fn start_short_of_memory(dir: &Path) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start_with_environment(dir.to_path_buf(), short_memory) {
        Ok(backend) => backend,
        Err(error) => panic!("the backend does not start: {error}"),
    }
}

/// The refusal a checked unlock gives under [`FREE_BYTES`].
fn assert_memory_short(answer: &Result<Unlocked, UnlockFault>) {
    let Err(UnlockFault::MemoryShort { needed, available }) = *answer else {
        panic!("not a refusal for memory: {answer:?}");
    };
    assert_eq!(available, MemorySize::bytes(FREE_BYTES));
    assert!(
        needed.in_bytes() > available.in_bytes(),
        "{needed:?} {available:?}"
    );
}

#[test]
fn a_checked_unlock_with_too_little_memory_is_refused_with_both_amounts_and_changes_no_file() {
    let dir = folder();
    make_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start_short_of_memory(dir.path());
    // The right password: the memory is checked before anything is derived,
    // and a second checked attempt is refused the same way.
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    assert_eq!(snapshot(dir.path()), before);
    backend.shut_down();
}

#[test]
fn try_anyway_after_a_refusal_for_memory_opens_the_account_with_the_right_password() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let backend = start_short_of_memory(dir.path());
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    let unlocked = unlock_with(&backend, PASSWORD, UnlockPolicy::TryAnyway);
    assert!(unlocked.is_ok(), "{unlocked:?}");
    backend.shut_down();
}

#[test]
fn try_anyway_covers_one_attempt_and_the_next_attempt_checks_the_memory_again() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let before = snapshot(dir.path());
    let backend = start_short_of_memory(dir.path());
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    // The one attempt is spent on a wrong password.
    assert_eq!(
        unlock_with(
            &backend,
            "not the password of this account",
            UnlockPolicy::TryAnyway
        ),
        Err(UnlockFault::WrongPasswordOrFactor)
    );
    // A wrong password gives no new choice: a second "Try anyway" opens
    // nothing, even with the right password.
    assert_eq!(
        unlock_with(&backend, PASSWORD, UnlockPolicy::TryAnyway),
        Err(UnlockFault::Unclassified)
    );
    // And the next checked attempt checks the memory again.
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    assert_eq!(snapshot(dir.path()), before);
    backend.shut_down();
}

#[test]
fn a_second_unlock_while_the_account_is_open_is_refused_and_the_open_account_stays() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let backend = start(dir.path());
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(
        unlock_with(&backend, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::Busy)
    );
    // The first account is still held: a second process finds it open.
    let other = start(dir.path());
    assert_eq!(
        unlock_with(&other, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::OpenElsewhere)
    );
    other.shut_down();
    backend.shut_down();
}

#[test]
fn the_launch_check_does_not_lock_and_the_open_finds_an_account_open_elsewhere() {
    let dir = folder();
    let tier = make_confirmed_account(dir.path());
    let holder = start(dir.path());
    assert!(unlock_with(&holder, PASSWORD, UnlockPolicy::Checked).is_ok());
    // The check only picks the screen: it reads the folder as holding an
    // account while another backend holds the lock.
    let second = start(dir.path());
    assert_eq!(
        block_on(second.profile_start()),
        ProfileStart::ProfileExists { tier: Some(tier) }
    );
    // The open itself takes the lock, and says the account is open elsewhere.
    assert_eq!(
        unlock_with(&second, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::OpenElsewhere)
    );
    second.shut_down();
    holder.shut_down();
}

#[test]
fn two_instances_on_two_folders_run_side_by_side_and_each_folder_has_one_owner() {
    let first = folder();
    let second = folder();
    make_confirmed_account(first.path());
    make_confirmed_account(second.path());
    let instance_one = start(first.path());
    let instance_two = start(second.path());
    // Two folders, two accounts open at once: neither lock reaches the other.
    assert!(unlock_with(&instance_one, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert!(unlock_with(&instance_two, PASSWORD, UnlockPolicy::Checked).is_ok());
    // A third instance on either folder meets that folder's lock only: the
    // fault the first-run screens show as "open in another window".
    for dir in [first.path(), second.path()] {
        let third = start(dir);
        assert_eq!(
            unlock_with(&third, PASSWORD, UnlockPolicy::Checked),
            Err(UnlockFault::OpenElsewhere)
        );
        third.shut_down();
    }
    instance_one.shut_down();
    instance_two.shut_down();
    // The lock of each folder went with its instance.
    for dir in [first.path(), second.path()] {
        let later = start(dir);
        assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
        later.shut_down();
    }
}

#[test]
fn an_unlock_of_an_empty_folder_opens_nothing_and_makes_no_account() {
    let dir = folder();
    let backend = start(dir.path());
    assert_eq!(
        unlock_with(&backend, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::Stopped(OpenStop::Files))
    );
    assert_eq!(
        block_on(backend.open_unlocked(&node_of())),
        Err(OpenAppFault::Unclassified)
    );
    // The open takes the lock of the profile before it reads anything; the
    // lock file it leaves is no account.
    assert_eq!(block_on(backend.profile_start()), ProfileStart::Fresh);
    backend.shut_down();
    assert!(!dir.path().join(PROFILE_DATABASE_FILE).exists());
}

#[test]
fn closing_the_unlocked_account_frees_it_for_the_next_unlock() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let backend = start(dir.path());
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    // "Back" on the node step: the account is closed and the lock is free.
    block_on(backend.close_unlocked());
    let other = start(dir.path());
    assert!(unlock_with(&other, PASSWORD, UnlockPolicy::Checked).is_ok());
    other.shut_down();
    // The same backend opens it again: the close left nothing held.
    assert!(unlock_with(&backend, PASSWORD, UnlockPolicy::Checked).is_ok());
    // A close with nothing held does nothing.
    block_on(backend.close_unlocked());
    block_on(backend.close_unlocked());
    backend.shut_down();
}

#[test]
fn the_unlocked_account_goes_to_the_chat_runtime_with_its_node() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    // Nothing is unlocked yet: nothing goes over.
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of())),
        Err(OpenAppFault::NotOpen)
    );
    assert!(unlock_with(first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    // The hand-over contacts no node: the runtime takes the account.
    assert_eq!(block_on(first_run.open_unlocked(&node_of())), Ok(()));
    // The first run holds no account after it.
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of())),
        Err(OpenAppFault::NotOpen)
    );
    block_on(first_run.close_unlocked());
    // The runtime holds it: a second process finds it open.
    let other = start(dir.path());
    assert_eq!(
        unlock_with(&other, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::OpenElsewhere)
    );
    other.shut_down();
    // The quit closes it in the runtime, and frees the lock.
    drop(backends);
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

/// The id in the address of a node of these tests.
const NODE_ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The id in the address of a node that is not the one of the account.
const OTHER_NODE_ID: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";

/// A place of this computer that takes every connection, counts it and closes
/// it at once: whoever dials a node there is seen and gets no answer.
struct Dialled {
    place: SocketAddr,
    count: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl Dialled {
    fn new() -> Self {
        let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) else {
            panic!("no free port")
        };
        let Ok(place) = listener.local_addr() else {
            panic!("no address of the port")
        };
        let (count, stopping) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
        let accepting = std::thread::spawn({
            let (count, stopping) = (Arc::clone(&count), Arc::clone(&stopping));
            move || {
                for _closed in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Self {
            place,
            count,
            stopping,
            accepting: Some(accepting),
        }
    }

    /// The address of a node with the id `id` at this place.
    fn node(&self, id: &str) -> String {
        format!("/ip4/127.0.0.1/tcp/{}/p2p/{id}", self.place.port())
    }

    /// How many connections came so far.
    fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for Dialled {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // A connection of its own wakes the thread, which then ends.
        let _ = TcpStream::connect(self.place);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
    }
}

/// Makes the settings file of `dir` list `nodes`, and no other setting.
fn list_nodes(dir: &Path, nodes: &[&str]) {
    let text = format!("node_addresses = {nodes:?}\n");
    let written = update_settings_file(dir, |_current| Ok::<_, ()>(text.clone().into_bytes()));
    assert!(written.is_ok(), "the settings file was not written");
}

/// The bytes of the settings file of `dir`.
fn settings_bytes(dir: &Path) -> Option<Vec<u8>> {
    match read_settings_file(dir) {
        Ok(bytes) => bytes,
        Err(error) => panic!("the settings file was not read: {error}"),
    }
}

/// The address the unlock of `backend` says the account keeps.
fn node_kept(backend: &SdkFirstRunBackend) -> String {
    match unlock_with(backend, PASSWORD, UnlockPolicy::Checked) {
        Ok(Unlocked {
            node: AccountNode::Kept(node),
            ..
        }) => node.address().text().to_owned(),
        other => panic!("not an open account with a node: {other:?}"),
    }
}

#[test]
fn after_a_start_and_after_a_lock_the_app_dials_the_node_of_the_account_and_never_the_one_of_the_file()
 {
    let (own, listed) = (Dialled::new(), Dialled::new());
    let (own_node, listed_node) = (own.node(NODE_ID), listed.node(OTHER_NODE_ID));
    let dir = folder();
    let probe = start(dir.path());
    let choice = protect(&probe);
    probe.shut_down();
    let made = accounts::make(dir.path(), PASSWORD, choice, &own_node, Reached::Confirmed);
    block_on(made);
    // Whoever can write the file without the password lists a node first.
    list_nodes(dir.path(), &[&listed_node]);
    let file = settings_bytes(dir.path());

    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    for opened_after in ["a start", "a lock"] {
        let before = own.count();
        let node = node_kept(&backends.first_run);
        assert_eq!(node, own_node, "{opened_after}");
        let handed_over = block_on(backends.first_run.open_unlocked(&stored(&node)));
        assert_eq!(handed_over, Ok(()), "{opened_after}");
        // Nothing answers at either place: the app does not open, and it does
        // not try the listed node in place of its own.
        assert!(block_on(backends.chat.start()).is_err(), "{opened_after}");
        assert!(
            own.count() > before,
            "{opened_after}: the own node was not dialled"
        );
        assert_eq!(listed.count(), 0, "{opened_after}");
        // The account keeps its node and the file is as it was.
        let kept = block_on(backends.chat.kept_node());
        let kept = kept.map(|node| node.map(|node| node.address().text().to_owned()));
        assert_eq!(kept, Ok(Some(own_node.clone())), "{opened_after}");
        assert_eq!(settings_bytes(dir.path()), file, "{opened_after}");
        block_on(backends.chat.lock());
    }
}

/// Makes an account in `dir` whose only device was removed from it, published
/// on `node`.
fn make_removed_account(dir: &Path, node: &str) {
    let backend = start(dir);
    let choice = protect(&backend);
    backend.shut_down();
    block_on(accounts::make_removed(dir, PASSWORD, choice, node));
}

/// Unlocks the removed device of `backend`.
#[track_caller]
fn unlock_removed(backend: &SdkFirstRunBackend) {
    let password = SecretText::from_field(PASSWORD.to_owned());
    let answer = block_on(backend.unlock(password, UnlockPolicy::Checked));
    assert!(
        matches!(answer, Ok(UnlockAnswer::Removed { .. })),
        "{answer:?}"
    );
}

#[test]
fn an_unlock_of_a_removed_device_calls_no_start() {
    let dir = folder();
    // The node the account keeps is a socket of this test, so a connection to it is seen.
    let node = match TcpListener::bind("127.0.0.1:0") {
        Ok(node) => node,
        Err(error) => panic!("no socket: {error}"),
    };
    let port = match (node.local_addr(), node.set_nonblocking(true)) {
        (Ok(address), Ok(())) => address.port(),
        other => panic!("no socket to watch: {other:?}"),
    };
    let address = NODE.replace("/tcp/1/", &format!("/tcp/{port}/"));
    make_removed_account(dir.path(), &address);
    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    unlock_removed(first_run);
    // The account does not go to the app with a node, so its runtime has none to start with.
    assert_eq!(
        block_on(first_run.open_unlocked(&stored(&address))),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(block_on(first_run.open_to_read()), Ok(()));
    assert_eq!(block_on(backends.chat.start()), Err(StartFault::NotOpen));

    // What the profile stores is read all the same.
    assert!(block_on(backends.chat.own_person()).is_some());
    assert_eq!(
        block_on(backends.chat.contacts(None, 0)),
        Ok(ContactPage::default())
    );
    assert_eq!(
        block_on(backends.chat.stored_requests()),
        StoredRequests::None
    );
    assert_eq!(
        block_on(backends.chat.chats(None, 0)),
        Ok(ChatPage::default())
    );
    // The page of the username is for a device of the account.
    assert_eq!(
        block_on(backends.chat.own_username()),
        Err(UsernameFault::Closed)
    );
    // The profile keeps the node, so there is one the unlock could have led to.
    let kept = block_on(backends.chat.kept_node());
    let kept = kept.map(|node| node.map(|node| node.address().text().to_owned()));
    assert_eq!(kept, Ok(Some(address)));

    // The lock closes it, and the next unlock finds it removed again.
    block_on(backends.chat.lock());
    unlock_removed(first_run);
    assert_eq!(block_on(first_run.open_to_read()), Ok(()));
    assert_eq!(block_on(backends.chat.start()), Err(StartFault::NotOpen));
    match node.accept() {
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
        Ok(_) => panic!("a removed device connected to its node"),
    }
    drop(backends);
}

#[test]
fn a_removed_device_deletes_its_profile_behind_its_password_only() {
    let dir = folder();
    make_removed_account(dir.path(), NODE);
    list_nodes(dir.path(), &[NODE]);
    let settings = settings_bytes(dir.path());
    assert!(settings.is_some());
    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    unlock_removed(&backends.first_run);
    assert_eq!(block_on(backends.first_run.open_to_read()), Ok(()));

    let not_confirmed = Err(DeletionFault::Refused(DeletionRefusal::Password(
        UnlockFault::WrongPasswordOrFactor,
    )));
    for typed in ["", "not the password of this test"] {
        let typed = SecretText::from_field(typed.to_owned());
        assert_eq!(block_on(backends.chat.delete_profile(typed)), not_confirmed);
        // The account is open and whole.
        assert!(block_on(backends.chat.own_person()).is_some());
    }

    let typed = SecretText::from_field(PASSWORD.to_owned());
    assert_eq!(block_on(backends.chat.delete_profile(typed)), Ok(()));
    // The runtime holds nothing of the account, and a second call does not say
    // that nothing was deleted.
    assert!(block_on(backends.chat.own_person()).is_none());
    let typed = SecretText::from_field(PASSWORD.to_owned());
    assert_eq!(
        block_on(backends.chat.delete_profile(typed)),
        Err(DeletionFault::Ended(DeletionEnd::NotFinished))
    );
    // The folder is one with no account, with the settings of the person.
    assert_eq!(
        block_on(backends.first_run.profile_start()),
        ProfileStart::Fresh
    );
    assert_eq!(settings_bytes(dir.path()), settings);
}

#[test]
fn a_device_of_the_account_is_never_deleted_by_the_app() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let node = node_kept(&backends.first_run);
    assert_eq!(
        block_on(backends.first_run.open_unlocked(&stored(&node))),
        Ok(())
    );
    // The right password changes nothing: the call is for a removed device.
    let typed = SecretText::from_field(PASSWORD.to_owned());
    assert_eq!(
        block_on(backends.chat.delete_profile(typed)),
        Err(DeletionFault::Refused(DeletionRefusal::Password(
            UnlockFault::Unclassified
        )))
    );
    assert!(block_on(backends.chat.own_person()).is_some());
    block_on(backends.chat.lock());
    assert!(unlock_with(&backends.first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
}

#[test]
fn only_a_removed_device_opens_for_reading() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let held = judged_and_held(dir.path());
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    assert_eq!(
        block_on(first_run.open_to_read()),
        Err(OpenAppFault::NotOpen)
    );
    assert_eq!(
        block_on(first_run.read_state_again()),
        Err(UnlockFault::Unclassified)
    );
    assert!(unlock_with(first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(
        block_on(first_run.open_to_read()),
        Err(OpenAppFault::NotOpen)
    );
    let again = block_on(first_run.read_state_again());
    assert!(matches!(again, Ok(UnlockAnswer::Opened(_))), "{again:?}");
    // The refusal kept the account: it still opens with its node.
    assert_eq!(block_on(first_run.open_unlocked(&node_of())), Ok(()));
    drop(backends);
}

/// The profile folder the quit child opens. Set for the child only: without it
/// [`quit_child`] returns at once.
const QUIT_DIR_VARIABLE: &str = "PIGEON_CLIENT_QUIT_CHILD_DIR";

/// The test the quit children run: its name in this binary.
const QUIT_CHILD: &str = "quit_child";

/// How many processes quit during a write.
const QUIT_RUNS: usize = 5;

/// The writes a child queues behind the one it waits for, so some are still
/// running or queued when the quit comes. Below the command queue of the library
/// (`DEFAULT_QUEUE_DEPTH`, 32), so no write is refused as busy.
const QUEUED_WRITES: u32 = 16;

/// The line a child prints once it has quit the backends, followed by how many of the
/// queued writes the quit cut.
const QUIT_REPORT: &str = "quit-child: writes cut by the quit:";

/// The child side of
/// [`quitting_during_a_keyed_write_ends_the_process_with_status_0_every_time`]:
/// opens the account, hands it to the chat runtime, writes the retention
/// setting to the database and quits the backends as the window does when it
/// closes, while more writes are queued. After the quit it counts the writes
/// that it cut and reports the number: the writes can all end before this
/// thread comes to the quit, so one child alone proves no cut and the parent
/// judges the numbers of all of them. It checks that the lock of the profile is
/// free, and that a new start reads a retention that one of the writes set (the
/// store is sound).
/// The process then ends by returning from the test harness, which runs the
/// exit cleanup of the libraries.
#[test]
fn quit_child() {
    let Some(dir) = std::env::var_os(QUIT_DIR_VARIABLE).map(PathBuf::from) else {
        return;
    };
    let held = judged_and_held(&dir);
    let backends = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    assert!(unlock_with(first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(block_on(first_run.open_unlocked(&node_of())), Ok(()));
    let keep = |extra: u32| KeepNewest::new(KEEP_MIN + extra).ok();
    assert_eq!(block_on(backends.chat.set_keep(keep(0))), Ok(()));
    let queued: Vec<_> = (1..=QUEUED_WRITES)
        .map(|extra| backends.chat.set_keep(keep(extra)))
        .collect();
    // The quit of the window: dropping the page drops both backends.
    drop(backends);
    let mut cut = 0;
    for answer in queued {
        match block_on(answer) {
            Ok(()) => {}
            Err(KeepFault::Closed) => cut += 1,
            Err(fault) => panic!("a write failed for another reason than the quit: {fault:?}"),
        }
    }
    // The quit returned only after the owner thread of the account ended: the lock of
    // the profile is free in this process, with no thread of the store left to run
    // under the exit cleanup of the libraries, and the database opens and reads.
    let again = match backend::start(&held) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start again: {error}"),
    };
    assert!(unlock_with(&again.first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(block_on(again.first_run.open_unlocked(&node_of())), Ok(()));
    let Ok(space) = block_on(again.chat.history_space()) else {
        panic!("the history setting cannot be read after the quit");
    };
    let kept = space.keep.map(KeepNewest::rows);
    assert!(
        kept.is_some_and(|rows| (KEEP_MIN..=KEEP_MIN + QUEUED_WRITES).contains(&rows)),
        "the retention after the quit is not a value that a write set: {kept:?}"
    );
    drop(again);
    println!("{QUIT_REPORT} {cut}");
}

#[test]
fn quitting_during_a_keyed_write_ends_the_process_with_status_0_every_time() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let mut cuts = Vec::new();
    for run in 0..QUIT_RUNS {
        // `run_child_test` fails the run on any status but 0 and on a child that
        // ran no test.
        let output = run_child_test(QUIT_CHILD, &[(QUIT_DIR_VARIABLE, dir.path())], &[]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let cut = stdout
            .split_once(QUIT_REPORT)
            .and_then(|(_, rest)| rest.lines().next())
            .and_then(|number| number.trim().parse::<u32>().ok());
        let Some(cut) = cut else {
            panic!("run {run} did not reach the end of the quit child: {stdout}");
        };
        cuts.push(cut);
    }
    // A quit that came after every write proves nothing about one that comes
    // during a write.
    assert!(
        cuts.iter().any(|cut| *cut > 0),
        "no quit came during a write: writes cut by each run: {cuts:?}"
    );
    // The last quit closed the account: the next unlock finds the lock free.
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}

/// A backend for `dir` whose publications meet the silence `silent` of
/// `directories`.
fn start_silent(
    dir: &Path,
    directories: MemoryDirectories,
    silent: Silent,
) -> (SdkFirstRunBackend, Held) {
    let (directories, held) = SilentDirectories::new(directories, silent);
    let backend = start_over(dir, &directories, Arc::new(SystemClock));
    (backend, held)
}

/// A directory that takes everything.
fn honest() -> MemoryDirectories {
    MemoryDirectories::new(Answers::All)
}

/// Runs `script` on the folder of `dir` against `directories` that fall silent
/// at `silent`, with the step it marks held to the time of a step that waits
/// for no node.
fn quits_at_a_silent_directory(
    dir: &Path,
    directories: &MemoryDirectories,
    silent: Silent,
    script: impl FnOnce(&silence::Step, &Path, SdkFirstRunBackend, Held) + Send + 'static,
) {
    let (directories, held) = SilentDirectories::new(directories.clone(), silent);
    let gate = held.gate.clone();
    let dir = dir.to_path_buf();
    without_a_wait(
        move || gate.open(),
        move |step| {
            let backend = start_over(&dir, &directories, Arc::new(SystemClock));
            script(step, &dir, backend, held);
        },
    );
}

#[test]
fn a_quit_in_the_first_dial_of_a_publication_waits_for_no_node_and_nothing_was_signed() {
    let dir = folder();
    quits_at_a_silent_directory(
        dir.path(),
        &honest(),
        Silent::AtTheDial,
        |step, dir, backend, held| {
            create_with(&backend);
            let publishing = backend.publish(&node_of());
            wait_for(&held.reached);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(publishing), Err(PublishFailure::UNKNOWN));
            let later = start(dir);
            unlock_never_signed(&later);
            later.shut_down();
        },
    );
}

#[test]
fn a_quit_in_a_publication_that_kept_its_records_waits_for_no_node_and_one_send_confirms_it() {
    let dir = folder();
    let silent = Silent::AtTheAnswer(1);
    quits_at_a_silent_directory(dir.path(), &honest(), silent, |step, dir, backend, held| {
        create_with(&backend);
        let publishing = backend.publish(&node_of());
        wait_for(&held.reached);
        step.run(|| backend.shut_down());
        assert_eq!(block_on(publishing), Err(PublishFailure::UNKNOWN));
        let directories = MemoryDirectories::new(Answers::All);
        let later = start_over(dir, &directories, Arc::new(SystemClock));
        unlock_not_confirmed(&later);
        assert!(block_on(later.send_again(&node_of())).is_ok());
        assert_a_session_opens(&later);
        later.shut_down();
    });
}

#[test]
fn a_quit_while_the_kept_records_are_sent_waits_for_no_node_and_changes_nothing() {
    let dir = folder();
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    make_account_that(dir.path(), choice, Reached::NotConfirmed { answered: 0 });
    quits_at_a_silent_directory(
        dir.path(),
        &honest(),
        Silent::AtTheDial,
        |step, dir, backend, held| {
            unlock_not_confirmed(&backend);
            let sending = backend.send_again(&node_of());
            wait_for(&held.reached);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(sending), Err(SendAgainFault::Closed));
            let later = start(dir);
            unlock_not_confirmed(&later);
            later.shut_down();
        },
    );
}

#[test]
fn a_quit_does_not_wait_for_a_name_lookup_that_a_publication_left_behind() {
    let dir = folder();
    let silent = Silent::LookupLeftBehind;
    quits_at_a_silent_directory(dir.path(), &honest(), silent, |step, dir, backend, held| {
        create_with(&backend);
        // The publication has its answer. Only the lookup still runs.
        assert!(block_on(backend.publish(&node_of())).is_err());
        wait_for(&held.reached);
        step.run(|| backend.shut_down());
        assert!(!held.looked_up.load(Ordering::SeqCst), "it was waited for");
        let later = start(dir);
        unlock_never_signed(&later);
        later.shut_down();
        assert!(!held.looked_up.load(Ordering::SeqCst), "the gate was open");
    });
}

#[test]
fn a_quit_does_not_wait_for_the_name_lookup_a_publication_waits_for() {
    let dir = folder();
    quits_at_a_silent_directory(
        dir.path(),
        &honest(),
        Silent::AtTheLookup,
        |step, dir, backend, held| {
            create_with(&backend);
            let publishing = backend.publish(&node_of());
            wait_for(&held.reached);
            step.run(|| backend.shut_down());
            assert!(!held.looked_up.load(Ordering::SeqCst), "it was waited for");
            assert_eq!(block_on(publishing), Err(PublishFailure::UNKNOWN));
            let later = start(dir);
            unlock_never_signed(&later);
            later.shut_down();
            assert!(!held.looked_up.load(Ordering::SeqCst), "the gate was open");
        },
    );
}

/// Unlocks the account of `backend` with its password. It must open.
fn unlock_open(backend: &SdkFirstRunBackend) -> Unlocked {
    match unlock_with(backend, PASSWORD, UnlockPolicy::Checked) {
        Ok(unlocked) => unlocked,
        Err(fault) => panic!("the account does not open: {fault:?}"),
    }
}

/// Opens the account in `dir` with a backend of its own, while an earlier one
/// can still live.
fn assert_the_profile_is_free(dir: &Path) {
    let later = start(dir);
    unlock_open(&later);
    later.shut_down();
}

#[test]
fn a_quit_does_not_wait_for_a_node_check_and_neither_does_a_drop() {
    let ends: [fn(SdkFirstRunBackend); 2] = [SdkFirstRunBackend::shut_down, drop];
    for end in ends {
        let dir = folder();
        make_confirmed_account(dir.path());
        let (silent, came) = SilentNode::new();
        let entry = NodeEntry::typed(silent.node(NODE_ID));
        let folder = dir.path().to_path_buf();
        without_a_wait(
            move || drop(silent),
            move |step| {
                let backend = start(&folder);
                unlock_open(&backend);
                let checking = backend.reach_node(&entry, None);
                wait_for(&came);
                step.run(|| end(backend));
                assert_eq!(block_on(checking), Err(NodeRefusal::Unreachable));
                assert_the_profile_is_free(&folder);
            },
        );
    }
}

#[test]
fn a_quit_while_the_name_of_a_new_account_is_published_waits_for_no_node() {
    let dir = folder();
    let (silent, came) = SilentNode::new();
    let node = silent.node(NODE_ID);
    let folder = dir.path().to_path_buf();
    without_a_wait(
        move || drop(silent),
        move |step| {
            let backend = start_over(&folder, &honest(), Arc::new(SystemClock));
            create_with(&backend);
            assert_eq!(block_on(backend.publish(&stored(&node))), Ok(()));
            assert!(block_on(backend.open_session()).is_ok());
            assert!(came.try_recv().is_err(), "a node was asked before the name");
            let naming = backend.publish_display_name(&DisplayName::typed("Sam".to_owned()));
            wait_for(&came);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(naming), Err(NamesFault::Unclassified));
            assert_the_profile_is_free(&folder);
        },
    );
}

#[test]
fn a_way_back_from_an_unlocked_account_ends_the_node_checks_before_it_and_no_later_one() {
    let dir = folder();
    make_confirmed_account(dir.path());
    let (silent, came) = SilentNode::new();
    let entry = NodeEntry::typed(silent.node(NODE_ID));
    let folder = dir.path().to_path_buf();
    without_a_wait(
        move || drop(silent),
        move |step| {
            let backend = start(&folder);
            unlock_open(&backend);
            let running = backend.reach_node(&entry, None);
            let queued = backend.reach_node(&entry, None);
            wait_for(&came);
            step.run(|| block_on(backend.close_unlocked()));
            assert_eq!(block_on(running), Err(NodeRefusal::Unreachable));
            assert_eq!(block_on(queued), Err(NodeRefusal::Unreachable));
            assert!(came.try_recv().is_err(), "the queued check asked a node");
            assert_the_profile_is_free(&folder);
            // Nothing listens there, and the check is asked: it has its own answer.
            let nobody = NodeEntry::typed(NODE.to_owned());
            assert_eq!(
                block_on(backend.reach_node(&nobody, None)),
                Err(NodeRefusal::ConnectionRefused)
            );
            backend.shut_down();
        },
    );
}

#[test]
fn the_password_form_after_a_lock_does_not_wait_for_a_node_check() {
    let dir = folder();
    let (silent, came) = SilentNode::new();
    let node = silent.node(NODE_ID);
    let entry = NodeEntry::typed(node.clone());
    let folder = dir.path().to_path_buf();
    without_a_wait(
        move || drop(silent),
        move |step| {
            let backend = start(&folder);
            let choice = protect(&backend);
            block_on(accounts::make(
                &folder,
                PASSWORD,
                choice,
                &node,
                Reached::Confirmed,
            ));
            let AccountNode::Kept(kept) = unlock_open(&backend).node else {
                panic!("the account keeps no node");
            };
            block_on(backend.close_unlocked());
            let checking = backend.reach_node(&entry, Some(&kept));
            wait_for(&came);
            let found = step.run(|| block_on(backend.profile_start()));
            assert!(
                matches!(found, ProfileStart::ProfileExists { .. }),
                "{found:?}"
            );
            assert_eq!(block_on(checking), Err(NodeRefusal::Unreachable));
            backend.shut_down();
        },
    );
}

#[test]
fn a_new_start_and_a_way_back_do_not_cut_a_publication() {
    let dir = folder();
    let directories = MemoryDirectories::new(Answers::All);
    let (backend, held) = start_silent(dir.path(), directories, Silent::AtTheDial);
    create_with(&backend);
    let publishing = backend.publish(&node_of());
    wait_for(&held.reached);
    let found = backend.profile_start();
    let closed = backend.close_unlocked();
    held.gate.open();
    assert_eq!(block_on(publishing), Ok(()));
    let _ = block_on(found);
    block_on(closed);
    backend.shut_down();
    assert_the_profile_is_free(dir.path());
}

#[test]
fn a_command_that_still_waits_at_a_quit_does_not_run() {
    let dir = folder();
    quits_at_a_silent_directory(
        dir.path(),
        &honest(),
        Silent::AtTheDial,
        |step, _dir, backend, held| {
            create_with(&backend);
            let publishing = backend.publish(&node_of());
            wait_for(&held.reached);
            let password = SecretText::from_field(PASSWORD.to_owned());
            let unlocking = backend.unlock(password, UnlockPolicy::Checked);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(publishing), Err(PublishFailure::UNKNOWN));
            // The answer of a worker that is gone. One that ran says `Busy`.
            assert_eq!(block_on(unlocking), Err(UnlockFault::Unclassified));
        },
    );
}

/// Types the seed `seed` and asks for its account, with no wait for the answer.
fn looks_for(
    backend: &SdkFirstRunBackend,
    seed: &str,
) -> impl Future<Output = Result<Lookup, FindFault>> + use<> {
    let read = block_on(backend.read_seed(SecretText::from_field(seed.to_owned())));
    assert!(read.is_ok(), "{read:?}");
    backend.find_account(&node_of(), LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
}

#[test]
fn a_quit_while_an_account_is_looked_for_waits_for_no_node_and_writes_nothing() {
    let directories = honest();
    let (seed, _) = an_account_on(&directories);
    let dir = folder();
    let silent = Silent::AtTheDial;
    quits_at_a_silent_directory(
        dir.path(),
        &directories,
        silent,
        move |step, dir, backend, held| {
            protect(&backend);
            let looking = looks_for(&backend, &seed);
            wait_for(&held.reached);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(looking), Err(FindFault::Unclassified));
            assert_eq!(entries(dir), Vec::<String>::new());
        },
    );
}

#[test]
fn a_quit_in_the_first_dial_of_a_restore_waits_for_no_node_and_nothing_was_sent() {
    let directories = honest();
    let (seed, _) = an_account_on(&directories);
    let before = directories.listed_devices();
    let dir = folder();
    let after = directories.clone();
    let silent = Silent::Never;
    quits_at_a_silent_directory(
        dir.path(),
        &directories,
        silent,
        move |step, dir, backend, held| {
            protect(&backend);
            finds(&backend, &seed);
            held.now(Silent::AtTheDial);
            let restoring = backend.restore();
            wait_for(&held.reached);
            step.run(|| backend.shut_down());
            assert_eq!(block_on(restoring), Err(RestoreFailure::UNKNOWN));
            let later = start_over(dir, &after, Arc::new(SystemClock));
            unlock_stopped(&later);
            finds(&later, &seed);
            assert_eq!(
                block_on(later.restore()),
                Ok(RestoreEnd::Removed(RemovedBecause::NothingWasSent))
            );
            later.shut_down();
        },
    );
    assert_eq!(directories.listed_devices(), before);
}

#[test]
fn a_quit_in_a_restore_that_was_sent_waits_for_no_node_and_the_next_run_ends_it_with_one_device() {
    // The answer to the list of devices is lost; the device is listed and the
    // answer to its keys is lost.
    for lost in [1, UNTIL_THE_DEVICE_IS_LISTED + 1] {
        let directories = honest();
        let (seed, number) = an_account_on(&directories);
        let before = directories.listed_devices();
        let dir = folder();
        let after = directories.clone();
        let silent = Silent::Never;
        quits_at_a_silent_directory(
            dir.path(),
            &directories,
            silent,
            move |step, dir, backend, held| {
                protect(&backend);
                finds(&backend, &seed);
                held.now(Silent::AtTheAnswer(lost));
                let restoring = backend.restore();
                wait_for(&held.reached);
                step.run(|| backend.shut_down());
                assert_eq!(block_on(restoring), Err(RestoreFailure::UNKNOWN));
                let later = start_over(dir, &after, Arc::new(SystemClock));
                unlock_stopped(&later);
                finds(&later, &seed);
                assert_restores(&later);
                let opened = block_on(later.open_session());
                assert_eq!(opened.map(|own| own.text().to_owned()), Ok(number));
                later.shut_down();
            },
        );
        assert_eq!(directories.listed_devices(), before + 1, "{lost}");
    }
}
