// SPDX-License-Identifier: AGPL-3.0-only
//! What every handle test starts from: a profile file in a temporary folder that the owner thread
//! opens, the connector double, and bounded waits (a failing test ends, it never hangs).

use std::{
    cell::{Cell, RefCell},
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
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
    handle::{Handle, HandleError, HandleLimits},
    new_device_draft::ProfileEnvironment,
};

/// The password of the profile of every test.
pub(super) const PASSWORD: &[u8] = b"handle test password";

/// The longest a test waits for the owner thread, in real time.
const PATIENCE: Duration = Duration::from_secs(30);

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
    let handle = Handle::spawn_on(
        runtime(),
        limits,
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        home.opener(),
    )
    .await
    .unwrap();
    track(&handle);
    handle
}

/// Has the outermost [`within`] wait for the owner thread of `handle` to end. It keeps the end
/// signal only: a clone of `Shared` would keep the handle alive, and the tests of the drop of the
/// last clone need it to end.
pub(super) fn track(handle: &Handle) {
    STARTED.with_borrow_mut(|ended| ended.push(Box::pin(handle.shared.wait_ended())));
}

/// How long a test waits for the owner thread of a handle it dropped to end.
const ENDING: Duration = Duration::from_secs(10);

type Ending = Pin<Box<dyn Future<Output = Result<(), HandleError>> + Send>>;

thread_local! {
    /// The ends of the owner threads that `start_with` made on this test thread.
    static STARTED: RefCell<Vec<Ending>> = const { RefCell::new(Vec::new()) };
    /// How many calls of `within` are running on this test thread.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Waits for `future` at most [`PATIENCE`]. The outermost call also waits, once `future` is done,
/// until the owner thread of every handle that `start_with` made has ended: a process that
/// exits while such a thread still closes the profile can fault inside the C libraries that
/// finish with it, and the test would fail with a signal after it passed.
pub(super) async fn within<T>(future: impl Future<Output = T>) -> T {
    DEPTH.set(DEPTH.get() + 1);
    let output = timeout(&TokioTimer, PATIENCE, future)
        .await
        .expect("the owner thread answers in time");
    DEPTH.set(DEPTH.get() - 1);
    if DEPTH.get() == 0 {
        for ending in STARTED.take() {
            let _ = timeout(&TokioTimer, ENDING, ending).await;
        }
    }
    output
}

/// Waits until `condition` holds, at most [`PATIENCE`].
pub(super) async fn until(condition: impl FnMut() -> bool) {
    crate::test_wait::until(PATIENCE, condition).await;
}

pub(super) fn network(name: &[u8]) -> NetworkId {
    crate::test_network::sdk_network(name)
}

/// The roles of one node, which takes both classes.
pub(super) fn roles() -> NodeRoles {
    NodeRoles::choose(&["node-a".to_owned()]).unwrap()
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

/// A card of `account` at one node address that a card accepts.
pub(super) fn card_of(account: &AccountId) -> ContactCard {
    ContactCard::new(
        &crate::identifiers::AccountId::from_crypto(*account),
        &[card_address()],
    )
    .unwrap()
}
