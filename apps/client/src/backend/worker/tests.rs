// SPDX-License-Identifier: AGPL-3.0-only
//! The worker on its own thread of the test: the way an unlocked account may
//! go, the unlock budget it is given, and the order of what happens to a typed
//! recovery seed.
//!
//! The environment of the library has no reader for its budget, so the test
//! pins what the worker is given; the rule for the environments is stated in
//! the doc of `base_environment`.
//!
//! The seeds are made by the library for these tests and belong to no account.
//! The node is a listener on this computer that hangs up on every caller.

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pigeon_platform::{data_dir::private_tempdir, key_files::read_settings_file};
use pigeon_sdk::test_support::OwnDeviceScene;
use pigeon_sdk::{UnlockBudget, new_device_draft::ProfileEnvironment};
use tokio::runtime::Runtime;

use super::{Connector, Outlets, Reach, RestoreHeld, Way, Worker, way_of};
use crate::backend::node_calls::Signal;
use crate::backend::notices::OwnNotices;
use crate::backend::settings::{LibrarySettings, parse};
use crate::backend::standing::Standing;
use crate::port::doubles::pasteboard::PastedSeedDouble;
use crate::port::doubles::{own_change, reached_node};
use crate::port::first_run::{
    FindFault, LowerTierChoice, ProfileStart, RestoreNodeFault, SeedProblem, SeedSheet,
    SessionFault,
};
use crate::port::notices::{NotRead, OwnChangeKind, OwnChanges, ThisDevice, Unread};
use crate::port::pasted_seed::{PastedCopy, PastedSeed};
use crate::secret::SecretText;

#[test]
fn an_unlocked_account_goes_the_way_its_read_leaves_open() {
    let list = vec![own_change(1, &[OwnChangeKind::DeviceAdded])];
    let state = Way::Nowhere(Unread::State);
    let notices = Way::Nowhere(Unread::Notices);
    for (this_device, changes, way) in [
        (
            Ok(ThisDevice::InAccount),
            Ok(list.clone()),
            Way::WithNode(list.clone()),
        ),
        // An unread list is no empty list: the account does not open.
        (Ok(ThisDevice::InAccount), Err(NotRead), notices),
        (Ok(ThisDevice::Removed), Ok(list.clone()), Way::ToRead),
        (Ok(ThisDevice::Removed), Err(NotRead), Way::ToRead),
        (Err(NotRead), Ok(list), state),
        (Err(NotRead), Err(NotRead), Way::Nowhere(Unread::State)),
    ] {
        let read = OwnChanges {
            this_device,
            changes,
        };
        assert_eq!(way_of(&read), way, "{read:?}");
    }
}

#[test]
fn the_worker_keeps_the_unlock_budget_of_the_settings_file_not_the_default() {
    let settings = parse(b"unlock_budget_ms = 1500").expect("the file is valid");
    let budget = LibrarySettings::of(&settings)
        .expect("the library takes it")
        .unlock_budget;
    assert_ne!(budget, UnlockBudget::DEFAULT);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");

    let gone = Signal::new();
    let worker = Worker::new(
        &runtime,
        "profile".into(),
        Outlets::none(),
        budget,
        ProfileEnvironment::for_open,
        Reach::of_the_product(gone.end()),
        OwnNotices::default(),
    );

    assert_eq!(worker.unlock_budget, budget);
}

/// A runtime that can ask a node, and the backend that is not gone.
fn alive() -> (Runtime, Signal) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    (runtime, Signal::new())
}

/// A node address the settings file takes.
const NODE: &str =
    "/dns/node.example.org/tcp/2049/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// A worker whose accepted seeds go to `pasted_seed`.
fn worker_over(
    alive: &(Runtime, Signal),
    pasted_seed: Option<Box<dyn PastedSeed>>,
) -> Worker<'_, Connector> {
    worker_in(Path::new("profile"), alive, pasted_seed)
}

/// As [`worker_over`], with the profile folder `dir`.
fn worker_in<'r>(
    dir: &Path,
    (runtime, signal): &'r (Runtime, Signal),
    pasted_seed: Option<Box<dyn PastedSeed>>,
) -> Worker<'r, Connector> {
    Worker::new(
        runtime,
        dir.into(),
        Outlets {
            chat: None,
            pasted_seed,
        },
        UnlockBudget::DEFAULT,
        || {
            ProfileEnvironment::for_open()
                .test_cost()
                .without_key_store()
        },
        Reach::of_the_product(signal.end()),
        OwnNotices::default(),
    )
}

/// A new seed of the library, as a person writes it down: 16 groups, each with
/// its check letter.
fn new_seed() -> String {
    let mut pending = pigeon_sdk::begin_identity().expect("a seed can be made");
    pending
        .expose_for_display(|text| {
            SeedSheet::new(text).map(|sheet| {
                sheet
                    .groups()
                    .map(|group| format!("{}{}", group.data, group.check))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        })
        .expect("the first display works")
        .expect("a sheet of 16 groups")
}

fn typed(text: &str) -> SecretText {
    SecretText::from_field(text.to_owned())
}

/// Whether nobody called `listener` yet.
fn nobody_called(listener: &TcpListener) -> bool {
    listener
        .accept()
        .is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
}

/// Runs `ask` while `listener` takes every caller and hangs up. Gives the
/// answer and how many called.
fn hanging_up<T>(listener: &TcpListener, ask: impl FnOnce() -> T) -> (T, usize) {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let node = scope.spawn(|| {
            let mut callers = 0;
            while !done.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok(_) => callers += 1,
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
            callers
        });
        let answer = ask();
        done.store(true, Ordering::Release);
        (answer, node.join().expect("the listener ends"))
    })
}

/// A listener in place of a node, and its address.
fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    listener
        .set_nonblocking(true)
        .expect("a listener that does not wait");
    let port = listener.local_addr().expect("an address").port();
    let id = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    (listener, format!("/ip4/127.0.0.1/tcp/{port}/p2p/{id}"))
}

#[test]
fn an_accepted_seed_goes_to_the_clipboard_port_after_the_parse_and_before_the_lookup() {
    let pasteboard = PastedSeedDouble::default();
    let alive = alive();
    let mut worker = worker_over(&alive, Some(Box::new(pasteboard.clone())));
    let (listener, node) = listener();
    let seed = new_seed();

    let read = worker.read_seed(typed(&seed));
    assert!(read.is_ok(), "the seed is not taken: {read:?}");
    // The answer is here: the port has the typed text, once, and no node was
    // called.
    assert_eq!(pasteboard.seen(), [seed.as_str()]);
    assert!(nobody_called(&listener));

    let (found, callers) = hanging_up(&listener, || {
        worker.find_account(&node, LowerTierChoice::FollowSelection)
    });
    assert!(callers > 0, "the node was not asked");
    assert_eq!(found, Some(Err(FindFault::Unreachable)));
    assert_eq!(pasteboard.seen().len(), 1);
}

#[test]
fn a_refused_seed_never_reaches_the_clipboard_port() {
    let pasteboard = PastedSeedDouble::default();
    let alive = alive();
    let mut worker = worker_over(&alive, Some(Box::new(pasteboard.clone())));
    let seed = new_seed();
    let short = seed.chars().take(20).collect::<String>();
    assert_eq!(worker.read_seed(typed(&short)), Err(SeedProblem::TooShort));
    assert_eq!(pasteboard.seen().len(), 0);
    assert!(matches!(worker.custody.restore, RestoreHeld::Nothing));
    // A refusal drops the seed that was held before it.
    assert!(worker.read_seed(typed(&seed)).is_ok());
    assert!(matches!(worker.custody.restore, RestoreHeld::Seed(_)));
    assert_eq!(worker.read_seed(typed(&short)), Err(SeedProblem::TooShort));
    assert_eq!(pasteboard.seen().len(), 1);
    assert!(matches!(worker.custody.restore, RestoreHeld::Nothing));
}

#[test]
fn another_try_at_a_node_makes_no_second_clipboard_call() {
    let pasteboard = PastedSeedDouble::default();
    let alive = alive();
    let mut worker = worker_over(&alive, Some(Box::new(pasteboard.clone())));
    let (listener, node) = listener();
    assert!(worker.read_seed(typed(&new_seed())).is_ok());
    for _ in 0..2 {
        let (found, callers) = hanging_up(&listener, || {
            worker.find_account(&node, LowerTierChoice::FollowSelection)
        });
        assert!(callers > 0, "the node was not asked");
        assert_eq!(found, Some(Err(FindFault::Unreachable)));
        // The seed is held for the next try.
        assert!(matches!(worker.custody.restore, RestoreHeld::Seed(_)));
    }
    assert_eq!(pasteboard.seen().len(), 1);
}

#[test]
fn a_worker_without_a_pasteboard_takes_the_seed_all_the_same() {
    let alive = alive();
    let mut worker = worker_over(&alive, None);
    assert!(worker.read_seed(typed(&new_seed())).is_ok());
    assert!(matches!(worker.custody.restore, RestoreHeld::Seed(_)));
}

#[test]
fn a_lookup_without_a_seed_asks_no_node() {
    let alive = alive();
    let mut worker = worker_over(&alive, None);
    let (listener, node) = listener();
    assert_eq!(
        worker.find_account(&node, LowerTierChoice::FollowSelection),
        Some(Err(FindFault::Unclassified))
    );
    assert!(nobody_called(&listener));
}

#[test]
fn a_cancel_drops_the_seed_of_the_restore() {
    let alive = alive();
    let mut worker = worker_over(&alive, None);
    assert!(worker.read_seed(typed(&new_seed())).is_ok());
    worker.cancel();
    assert!(matches!(worker.custody.restore, RestoreHeld::Nothing));
}

#[test]
fn a_flow_that_starts_again_after_a_lock_finds_no_seed() {
    // The first run asks this at its start and after every lock, also the one
    // of a device that was removed.
    let alive = alive();
    let mut worker = worker_over(&alive, None);
    assert!(worker.read_seed(typed(&new_seed())).is_ok());
    let _ = worker.profile_start();
    assert!(matches!(worker.custody.restore, RestoreHeld::Nothing));
}

#[test]
fn the_screen_says_that_the_app_tries_exactly_where_a_seed_reaches_the_port() {
    // One value: the port the worker calls is the one the words are read from.
    for (pasteboard, copy, calls) in [
        (Some(PastedSeedDouble::default()), PastedCopy::Tried, 1),
        (None, PastedCopy::Left, 0),
    ] {
        let port = pasteboard
            .clone()
            .map(|double| -> Box<dyn PastedSeed> { Box::new(double) });
        assert_eq!(PastedCopy::of(port.as_deref()), copy);
        let alive = alive();
        let mut worker = worker_over(&alive, port);
        assert!(worker.read_seed(typed(&new_seed())).is_ok());
        let seen = pasteboard.map_or(0, |double| double.seen().len());
        assert_eq!(seen, calls);
    }
}

#[test]
fn a_session_opens_only_in_the_account_and_every_other_standing_drops_the_password() {
    for (standing, answer) in [
        (Some(Standing::InAccount), Ok(())),
        (Some(Standing::Removed), Err(SessionFault::PasswordGone)),
        (Some(Standing::NotRead), Err(SessionFault::PasswordGone)),
        (None, Err(SessionFault::PasswordGone)),
    ] {
        let alive = alive();
        let mut worker = worker_over(&alive, None);
        worker.custody.password = Some(typed("four random words typed here"));
        assert_eq!(worker.only_in_the_account(standing), answer, "{standing:?}");
        // The answer and the password say the same.
        assert_eq!(
            worker.custody.password.is_some(),
            answer.is_ok(),
            "{standing:?}"
        );
    }
}

#[test]
fn the_node_of_a_restore_is_written_only_into_a_folder_that_holds_no_account() {
    let node = reached_node(NODE);
    let alive = alive();
    let empty = private_tempdir().expect("a folder");
    let worker = worker_in(empty.path(), &alive, None);
    assert_eq!(worker.save_node_of_a_restore(&node), Ok(()));
    let written = read_settings_file(empty.path()).expect("the file is read");
    let written = String::from_utf8(written.expect("a file")).expect("text");
    assert!(written.contains(NODE), "{written}");

    // The restore was chosen, and then a whole account came into the folder.
    let taken = private_tempdir().expect("a folder");
    let worker = worker_in(taken.path(), &alive, None);
    drop(OwnDeviceScene::create(taken.path()));
    let refused = worker.save_node_of_a_restore(&node);
    assert!(
        matches!(
            refused,
            Err(RestoreNodeFault::Folder(ProfileStart::ProfileExists { .. }))
        ),
        "{refused:?}"
    );
    let written = read_settings_file(taken.path()).expect("the folder is read");
    assert_eq!(written, None);
}
