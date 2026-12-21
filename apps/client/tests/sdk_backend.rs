// SPDX-License-Identifier: AGPL-3.0-only
//! The real backend of the first-run flow, on the account library and a
//! profile folder of its own.
//!
//! Nothing here is a double: every seed is made by the library, every profile
//! is a real profile in a temporary folder, and every answer is the typed
//! state the window would show. No test needs a node; the one publication is
//! sent to a port of this computer that nothing listens on.
//!
//! The tests that open a profile fail with the `TargetRefused` state on a
//! target the platform gate does not admit.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;

use pigeon_crypto::mothers::doubles::FixedMemory;
use pigeon_platform::{memory::MemInfo, monotonic::ManualMonotonicClock};
use pigeon_sdk::new_device_draft::ProfileEnvironment;

use pigeon_client::backend;
use pigeon_client::backend::sdk_first_run::{PROFILE_DATABASE_FILE, SdkFirstRunBackend};
use pigeon_client::port::chat::ChatBackend;
use pigeon_client::port::first_run::{
    CharacterPlace, CreateFault, DisplayName, Findability, FirstRecords, FirstRunBackend,
    GroupAsked, GroupCheck, LowerTierChoice, MemorySize, NamesFault, NodeAddress, NodeRefusal,
    OpenAppFault, ProfileStart, ProtectRefusal, PublishFailure, PublishFault, SeedFault,
    SessionFault, Tier, UnlockFault, UnlockPolicy, Unlocked, UsernameText,
};
use pigeon_client::port::space::{KEEP_MIN, KeepFault, KeepNewest};
use pigeon_client::secret::SecretText;
use pigeon_test_support::child_test::run_child_test;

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

/// A backend for the profile folder `dir`.
fn start(dir: &Path) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start(dir.to_path_buf()) {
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

/// What one display of a seed gave: the sixteen groups as shown, and the
/// group the backend asks back.
struct Shown {
    groups: Vec<String>,
    asked: GroupAsked,
    displays: usize,
}

impl Shown {
    /// The text of the asked group, as the person reads it from the notes.
    fn right_answer(&self) -> SecretText {
        let index = usize::from(self.asked.number()) - 1;
        SecretText::from_field(self.groups[index].clone())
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
    let mut displays = 0;
    let asked = backend.reveal_seed(&mut |sheet| {
        displays += 1;
        groups = sheet.groups().map(|group| group.data.to_owned()).collect();
    });
    match asked {
        Ok(asked) => Shown {
            groups,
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
fn a_node_address_is_accepted_as_typed_without_the_space_around_it() {
    let dir = folder();
    let backend = start(dir.path());
    let plain = backend.check_node_address(NODE);
    assert_eq!(plain.as_ref().map(NodeAddress::text), Ok(NODE));
    let padded = backend.check_node_address(&format!("  {NODE}\n"));
    assert_eq!(padded, plain);
    backend.shut_down();
}

#[test]
fn a_text_that_is_no_node_address_is_refused() {
    let dir = folder();
    let backend = start(dir.path());
    for typed in [
        "",
        "   ",
        "not an address",
        "https://example.org",
        "/ip4/127.0.0.1/tcp/1/p2p/not-a-peer-id",
    ] {
        assert_eq!(
            backend.check_node_address(typed),
            Err(NodeRefusal::Malformed),
            "{typed:?}"
        );
    }
    backend.shut_down();
}

#[test]
fn an_address_with_no_node_id_is_refused_for_the_missing_id_and_with_it_is_taken() {
    let dir = folder();
    let backend = start(dir.path());
    for typed in [
        "/ip4/127.0.0.1/tcp/1",
        "  /dns4/node.example.org/tcp/4001\n",
    ] {
        assert_eq!(
            backend.check_node_address(typed),
            Err(NodeRefusal::NoPeerId),
            "{typed:?}"
        );
    }
    assert!(backend.check_node_address(NODE).is_ok());
    backend.shut_down();
}

#[test]
fn a_seed_is_shown_once_as_sixteen_groups_and_one_of_them_is_asked_back() {
    let dir = folder();
    let backend = start(dir.path());
    let shown = reveal(&backend);
    assert_eq!(shown.displays, 1);
    assert_eq!(shown.groups.len(), 16);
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
    let node = match backend.check_node_address(NODE) {
        Ok(node) => node,
        Err(refusal) => panic!("the address was refused: {refusal:?}"),
    };
    assert_eq!(
        block_on(backend.publish(&node)),
        Err(PublishFailure::UNKNOWN)
    );
    assert_eq!(
        block_on(backend.open_session()),
        Err(SessionFault::Unclassified)
    );
    assert_eq!(
        block_on(backend.publish_display_name(&DisplayName::typed("Sam".to_owned()))),
        Err(NamesFault::Unclassified)
    );
    assert_eq!(
        block_on(backend.publish_username(
            &UsernameText::typed("sam".to_owned()),
            Findability::FullUsernameOnly
        )),
        Err(NamesFault::Unclassified)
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
fn a_password_and_a_matched_group_make_a_profile_that_opens_without_a_node() {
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
    let node = match backend.check_node_address(NODE) {
        Ok(node) => node,
        Err(refusal) => panic!("the address was refused: {refusal:?}"),
    };
    // A node that did not answer is a fault before anything is signed: the
    // identity is kept able to publish, here or at another node.
    let not_signed = Err(PublishFailure {
        fault: PublishFault::Unreachable,
        records: FirstRecords::NotSigned,
    });
    assert_eq!(block_on(backend.publish(&node)), not_signed);
    assert_eq!(block_on(backend.publish(&node)), not_signed);
    // The account opens with the password the backend kept, and has a number.
    let number = match block_on(backend.open_session()) {
        Ok(number) => number,
        Err(fault) => panic!("the account does not open: {fault:?}"),
    };
    assert_account_number_form(number.text());
    block_on(backend.close_session());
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

/// A creation that stopped after its key file and before its database was
/// moved into place made no profile. The library cannot tell that before the
/// password, so the launch check reads the folder as holding an account; the
/// unlock then names the leftover, and the next "Create a new account" makes
/// the account (and clears what the stopped one left).
#[test]
fn a_creation_that_stopped_before_its_database_was_in_place_is_offered_a_fresh_start_after_the_unlock_names_it()
 {
    let dir = folder();
    let backend = start(dir.path());
    let choice = protect(&backend);
    let shown = reveal(&backend);
    assert_eq!(
        backend.confirm_group(shown.right_answer()),
        Ok(GroupCheck::Matched)
    );
    let created = block_on(backend.create_profile(choice));
    assert!(created.is_ok(), "{created:?}");
    backend.shut_down();
    put_the_database_back_to_its_staging_name(dir.path());

    let later = start(dir.path());
    // The key file is there, so its label is read all the same.
    assert_eq!(
        block_on(later.profile_start()),
        ProfileStart::ProfileExists { tier: created.ok() }
    );
    assert_eq!(
        unlock_with(&later, PASSWORD, UnlockPolicy::Checked),
        Err(UnlockFault::IncompleteCreation)
    );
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

/// Leaves in `dir` what a creation that stopped before its rename leaves: the
/// key file beside the staging database of its own creation.
fn put_the_database_back_to_its_staging_name(dir: &Path) {
    let database = dir.join(PROFILE_DATABASE_FILE);
    let staging = dir.join(format!("{PROFILE_DATABASE_FILE}.creating"));
    if let Err(error) = pigeon_test_support::files::rename(&database, &staging) {
        panic!("the database does not move to its staging name: {error}");
    }
}

/// Makes an account in `dir` under [`PASSWORD`] and stops its backend, as a
/// person who made the account and closed the app. Gives its protection.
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

/// The node address of these tests, as `backend` checked it.
fn node_of(backend: &dyn FirstRunBackend) -> NodeAddress {
    match backend.check_node_address(NODE) {
        Ok(node) => node,
        Err(refusal) => panic!("the node address was refused: {refusal:?}"),
    }
}

/// Unlocks the account of `backend` with `password`.
fn unlock_with(
    backend: &SdkFirstRunBackend,
    password: &str,
    policy: UnlockPolicy,
) -> Result<Unlocked, UnlockFault> {
    block_on(backend.unlock(SecretText::from_field(password.to_owned()), policy))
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
    let tier = make_account(dir.path());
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
        block_on(backend.open_unlocked(&node_of(&backend))),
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
    make_account(dir.path());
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
    make_account(dir.path());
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

/// The environment of an unlock on a computer with [`FREE_BYTES`] free.
fn short_memory() -> ProfileEnvironment {
    let reading = MemInfo {
        available: FREE_BYTES,
        total: 16 << 30,
    };
    ProfileEnvironment::with_ports(
        Box::new(FixedMemory(reading)),
        Box::new(ManualMonotonicClock::stopped()),
    )
}

/// A backend whose unlock sees [`FREE_BYTES`] of free memory.
fn start_short_of_memory(dir: &Path) -> SdkFirstRunBackend {
    match SdkFirstRunBackend::start_with_unlock_environment(dir.to_path_buf(), short_memory) {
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
    make_account(dir.path());
    let backend = start_short_of_memory(dir.path());
    assert_memory_short(&unlock_with(&backend, PASSWORD, UnlockPolicy::Checked));
    let unlocked = unlock_with(&backend, PASSWORD, UnlockPolicy::TryAnyway);
    assert!(unlocked.is_ok(), "{unlocked:?}");
    backend.shut_down();
}

#[test]
fn try_anyway_covers_one_attempt_and_the_next_attempt_checks_the_memory_again() {
    let dir = folder();
    make_account(dir.path());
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
    make_account(dir.path());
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
    let tier = make_account(dir.path());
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
    make_account(first.path());
    make_account(second.path());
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
        Err(UnlockFault::Unclassified)
    );
    assert_eq!(
        block_on(backend.open_unlocked(&node_of(&backend))),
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
    make_account(dir.path());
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
fn the_unlocked_account_goes_to_the_chat_runtime_with_the_node_the_person_named() {
    let dir = folder();
    make_account(dir.path());
    let backends = match backend::start(dir.path().to_path_buf()) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    // Nothing is unlocked yet: nothing goes over.
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of(first_run))),
        Err(OpenAppFault::NotOpen)
    );
    assert!(unlock_with(first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    // The hand-over contacts no node: the runtime takes the account.
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of(first_run))),
        Ok(())
    );
    // The first run holds no account after it.
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of(first_run))),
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
/// that it cut, checks that the lock of the profile is free, and that a new
/// start reads a retention that one of the writes set (the store is sound).
/// The process then ends by returning from the test harness, which runs the
/// exit cleanup of the libraries.
#[test]
fn quit_child() {
    let Some(dir) = std::env::var_os(QUIT_DIR_VARIABLE).map(PathBuf::from) else {
        return;
    };
    let backends = match backend::start(dir.clone()) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start: {error}"),
    };
    let first_run = &backends.first_run;
    assert!(unlock_with(first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(
        block_on(first_run.open_unlocked(&node_of(first_run))),
        Ok(())
    );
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
    assert!(
        cut >= 1,
        "the quit cut no write: it did not come during one"
    );
    // The quit returned only after the owner thread of the account ended: the lock of
    // the profile is free in this process, with no thread of the store left to run
    // under the exit cleanup of the libraries, and the database opens and reads.
    let again = match backend::start(dir) {
        Ok(backends) => backends,
        Err(error) => panic!("the backends do not start again: {error}"),
    };
    assert!(unlock_with(&again.first_run, PASSWORD, UnlockPolicy::Checked).is_ok());
    assert_eq!(
        block_on(again.first_run.open_unlocked(&node_of(&again.first_run))),
        Ok(())
    );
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
    make_account(dir.path());
    for run in 0..QUIT_RUNS {
        // `run_child_test` fails the run on any status but 0 and on a child that
        // ran no test.
        let output = run_child_test(QUIT_CHILD, &[(QUIT_DIR_VARIABLE, dir.path())], &[]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(QUIT_REPORT),
            "run {run} did not reach the end of the quit child: {stdout}"
        );
    }
    // The last quit closed the account: the next unlock finds the lock free.
    let later = start(dir.path());
    assert!(unlock_with(&later, PASSWORD, UnlockPolicy::Checked).is_ok());
    later.shut_down();
}
