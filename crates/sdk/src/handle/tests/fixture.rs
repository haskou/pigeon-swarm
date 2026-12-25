// SPDX-License-Identifier: AGPL-3.0-only
//! What every handle test starts from: a profile file in a temporary folder that the owner thread
//! opens, the connector double, and bounded waits (a failing test ends, it never hangs).

use std::{
    any::Any,
    cell::{Cell, RefCell},
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use pigeon_crypto::{
    account::AccountId,
    clock::{Timer as _, timeout},
};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};

use super::net::{Net, Script};
use crate::{
    ContactCard, NetworkId, NodeRoles, Profile, ProfileError,
    handle::{
        Handle, HandleError, HandleLimits,
        deletion::{Deletions, requests},
        unsent::{self, UnsentServer},
    },
    new_device_draft::ProfileEnvironment,
    node_address::KnownNode,
    test_profile_net::ADDRESS_TWO,
};

/// The password of the profile of every test.
pub(super) const PASSWORD: &[u8] = b"handle test password";

/// The longest a test waits for the owner thread, in real time.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);

/// A profile file in a folder that lives as long as this value.
pub(super) struct Home {
    directory: tempfile::TempDir,
}

impl Home {
    pub(super) fn new() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    pub(super) fn path(&self) -> PathBuf {
        self.directory.path().join("profile.db")
    }

    /// This home, whose profile nothing holds open, moved to the disk of the folder of the test
    /// program: a measurement fills a profile in memory and pays for its commits on a disk.
    pub(super) fn moved_to_the_disk(self) -> Self {
        let program = std::env::current_exe().unwrap();
        let directory = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
        for entry in std::fs::read_dir(self.directory.path()).unwrap() {
            let entry = entry.unwrap();
            let copy = directory.path().join(entry.file_name());
            pigeon_test_support::files::copy(entry.path(), &copy).unwrap();
            std::fs::File::open(&copy).unwrap().sync_all().unwrap();
        }
        Self { directory }
    }

    /// The opener that creates the profile of the account of mother A, or opens it again, inside
    /// the owner thread.
    pub(super) fn opener(&self) -> impl FnOnce() -> Result<Profile, ProfileError> + Send + 'static {
        let path = self.path();
        move || {
            Profile::open_or_create_in(
                &path,
                PASSWORD,
                pigeon_crypto::mothers::provisioning_a(),
                &ProfileEnvironment::for_open(),
            )
        }
    }

    /// Opens the file on this thread: it fails with `AlreadyOpen` while a handle holds it.
    pub(super) fn open_here(&self) -> Result<Profile, ProfileError> {
        Profile::open_existing_in(&self.path(), PASSWORD, &ProfileEnvironment::for_open())
    }

    /// Waits until the file can be opened here, which is when the owner thread released the lock.
    pub(super) async fn reopened(&self) -> Profile {
        within(async {
            loop {
                if let Ok(profile) = self.open_here() {
                    return profile;
                }
                TokioTimer.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }
}

/// The requests of nobody to delete `profile`, for a test of the signals of the owner thread.
pub(super) fn no_deletions(profile: &Profile) -> Deletions<'_> {
    Deletions::new(requests().1, profile)
}

/// The requests of nobody on an unsent text of `profile`, as [`no_deletions`].
pub(super) fn no_unsent(profile: &Profile) -> UnsentServer<'_> {
    UnsentServer::new(unsent::requests().1, profile)
}

/// The builder of the runtime of a normal owner thread.
pub(super) fn runtime() -> tokio::runtime::Builder {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all();
    runtime
}

/// A handle over `home` on the connector double of `script`, with the default limits.
pub(super) async fn start(home: &Home, script: &Arc<Script>) -> Handle {
    start_with(HandleLimits::default(), home, script).await
}

/// A handle over `home` on the connector double of `script`.
pub(super) async fn start_with(limits: HandleLimits, home: &Home, script: &Arc<Script>) -> Handle {
    Handle::spawn_on(
        runtime(),
        limits,
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        home.opener(),
    )
    .await
    .unwrap()
}

/// Has the outermost [`within`] wait for the end of an owner thread that this test thread started.
/// `Handle::spawn_on` calls it for every thread it starts, so a spawn that the test dropped
/// before it answered is waited for too. It keeps the end signal only: a clone of `Shared` would
/// keep the handle alive, and the tests of the drop of the last clone need it to end.
pub(in crate::handle) fn track(
    ending: impl Future<Output = Result<(), HandleError>> + Send + 'static,
) {
    STARTED.with_borrow_mut(|ended| ended.push(Box::pin(ending)));
}

/// How long a test waits for the owner thread of a handle it dropped to end.
const ENDING: Duration = Duration::from_secs(10);

pub(super) type Ending = Pin<Box<dyn Future<Output = Result<(), HandleError>> + Send>>;

thread_local! {
    /// The ends of the owner threads that `Handle::spawn_on` started on this test thread.
    static STARTED: RefCell<Vec<Ending>> = const { RefCell::new(Vec::new()) };
    /// How many calls of `within` are running on this test thread.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// A future that ends with the panic of the future it polls, as a value, so the caller decides
/// when the panic goes on.
struct CatchPanic<F>(Pin<Box<F>>);

impl<F: Future> Future for CatchPanic<F> {
    type Output = Result<F::Output, Box<dyn Any + Send>>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        match catch_unwind(AssertUnwindSafe(|| self.0.as_mut().poll(context))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Err(panic) => Poll::Ready(Err(panic)),
        }
    }
}

/// Waits for `future` at most [`PATIENCE`]. The outermost call also waits, once `future` is done
/// or panicked, until every owner thread that `Handle::spawn_on` started on this thread has been
/// joined (the end signal is sent only after the join, `thread_end.rs`): a process that exits
/// while such a thread still runs, even only its thread-local destructors, can fault inside the
/// C libraries that clean up at exit (`SQLCipher` and `OpenSSL`, ADR 0028 section 2.9, "Shutdown
/// and drop order"), and the test would fail with a signal instead of its message. A panic of
/// `future`, and a wait that ran out, go on to the caller after that wait.
pub(super) async fn within<T>(future: impl Future<Output = T>) -> T {
    DEPTH.set(DEPTH.get() + 1);
    let outcome = CatchPanic(Box::pin(timeout(&TokioTimer, PATIENCE, future))).await;
    DEPTH.set(DEPTH.get() - 1);
    if DEPTH.get() == 0 {
        for ending in STARTED.take() {
            let _ = timeout(&TokioTimer, ENDING, ending).await;
        }
    }
    match outcome {
        Ok(output) => output.expect("the owner thread answers in time"),
        Err(panic) => resume_unwind(panic),
    }
}

/// Waits until `condition` holds, at most [`PATIENCE`].
pub(super) async fn until(condition: impl FnMut() -> bool) {
    crate::test_wait::until(PATIENCE, condition).await;
}

pub(super) fn network(name: &[u8]) -> NetworkId {
    crate::test_network::sdk_network(name)
}

/// The roles of one node, which takes both classes. It is not the node of [`card_address`].
pub(super) fn roles() -> NodeRoles {
    NodeRoles::choose(&[ADDRESS_TWO.to_owned()]).unwrap()
}

/// The roles of two nodes, each at an address a card accepts: the own mailbox is at the first, the
/// directory and the intro queues of others at the second.
pub(super) fn split_roles() -> NodeRoles {
    let at = |index: u8| {
        format!(
            "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
            crate::test_network::fixed_peer_id(index)
        )
    };
    NodeRoles::choose(&[at(1), at(2)]).unwrap()
}

/// The one node address of the cards of [`card_of`], and so the address a send to such a card
/// dials.
pub(super) fn card_address() -> String {
    format!(
        "/ip4/10.0.0.1/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(1)
    )
}

/// The node `index` as a person chose it. The node 1 is the one of [`card_address`] and the own
/// node of [`split_roles`].
pub(super) fn known_node(index: u8) -> KnownNode {
    KnownNode::parse(&format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    ))
    .unwrap()
}

/// A card of `account` at one node address that a card accepts.
pub(super) fn card_of(account: &AccountId) -> ContactCard {
    ContactCard::new(
        &crate::identifiers::AccountId::from_crypto(*account),
        &[card_address()],
    )
    .unwrap()
}

#[tokio::test]
async fn a_panic_inside_within_reaches_the_caller_only_after_the_owner_thread_ended() {
    let mut ended = None;
    let outcome = CatchPanic(Box::pin(within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        ended = Some(handle.shared.wait_ended());
        panic!("a failed assertion of a test, with the handle alive");
    })))
    .await;

    assert!(outcome.is_err(), "the panic goes on to the caller");
    let mut ended = Box::pin(ended.expect("the closure ran up to its panic"));
    let polled = ended
        .as_mut()
        .poll(&mut Context::from_waker(std::task::Waker::noop()));
    assert!(
        matches!(polled, Poll::Ready(Ok(()))),
        "the owner thread had ended when the panic arrived"
    );
}
