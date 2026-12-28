// SPDX-License-Identifier: AGPL-3.0-only
//! The time limit of the tests that poll a receiver. The node double of such a test holds a
//! [`ReadLimit`] and restarts it at each read, so a poll that never answers ends the test here, with
//! a text that says so, long before the test runner kills it.
//!
//! The time is real and runs on a thread of its own. A poll that asks again and again without a
//! wait never gives its thread back, so no timeout beside it on the same thread ends it, on a
//! paused clock or on a real one. For the same reason the limit ends the process and not only the
//! test: `cargo nextest` runs each test in its own process, and reports this one as failed.
//!
//! The integration tests include this file by its path.

use std::{
    cell::RefCell,
    collections::BTreeSet,
    env::{temp_dir, var_os},
    fs,
    io::Write as _,
    os::unix::process::CommandExt as _,
    path::PathBuf,
    process::{Command, exit},
    sync::{
        Arc, Weak,
        mpsc::{RecvTimeoutError, Sender, channel},
    },
    thread,
    time::Duration,
};

/// The longest time between two reads in a test. Every test that passes keeps below 3 s on a host
/// with nothing else to do, and the rest is room for a loaded one. It stays below the 30 s after
/// which the test runner calls a test slow.
const LIMIT: Duration = Duration::from_secs(20);

/// The longest time from the first node of a test to its end, under `cargo nextest`: a receiver that
/// reads on without an end is stopped here. It stays below the 120 s after which that runner kills
/// the test, whose temporary folders would then stay.
const WHOLE_LIMIT: Duration = Duration::from_secs(100);

thread_local! {
    /// The limit of the test that runs on this thread, while a node of it lives.
    static OF_THIS_TEST: RefCell<Weak<Sender<()>>> = const { RefCell::new(Weak::new()) };

    /// The time of the whole test, from its first node to the end of its thread: a test may make one
    /// scene after another, and [`WHOLE_LIMIT`] is for all of them.
    static WHOLE_TEST: Sender<()> =
        start(WHOLE_LIMIT, "the test did not end: a receiver reads on without an end, or the test is too slow");
}

/// Ends the test when none of its nodes was read for [`LIMIT`], or, under `cargo nextest`,
/// [`WHOLE_LIMIT`] after its first node. The nodes that a test makes on its thread share one limit,
/// so a node that nobody reads ends nothing beside one that is read. Dropped with the last of them,
/// the limit between two reads ends nothing either.
pub(crate) struct ReadLimit(Arc<Sender<()>>);

impl Default for ReadLimit {
    fn default() -> Self {
        OF_THIS_TEST.with_borrow_mut(|running| {
            if let Some(limit) = running.upgrade() {
                return Self(limit);
            }
            // Only this runner kills a test that takes long; a measurement under `cargo test` may.
            if var_os("NEXTEST").is_some() {
                WHOLE_TEST.with(|_started| {});
            }
            let limit = Arc::new(start(
                LIMIT,
                "no read reached a node of this test: a poll of the receiver does not answer",
            ));
            *running = Arc::downgrade(&limit);
            Self(limit)
        })
    }
}

impl ReadLimit {
    /// A node was read: the time begins again.
    pub(crate) fn restart(&self) {
        // The thread lives as long as this end of the channel, so the send reaches it.
        let _ = self.0.send(());
    }
}

/// Starts the time on its thread, which ends with the last sender. After `limit` without a restart
/// the test fails with `reason`.
fn start(limit: Duration, reason: &'static str) -> Sender<()> {
    let (restarts, restarted) = channel();
    thread::spawn(move || {
        loop {
            match restarted.recv_timeout(limit) {
                Ok(()) => {}
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => fail(limit, reason),
            }
        }
    });
    restarts
}

/// Ends the process as a failed test. The `reason` goes straight to the stream, because the output
/// of a thread that a test started is captured and would be lost with the process.
///
/// The process becomes a shell that removes the temporary folders in which the test has a file open,
/// which no destructor does any more, and exits. A plain exit first runs the cleanup of the C libraries, beside the
/// thread of the test that may still use them, and a crash there reads as a signal and not as a
/// failed test. The shell has no such thread, so nothing writes to the folders any more either.
fn fail(limit: Duration, reason: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "after {limit:?}: {reason}");
    // It returns only when the shell did not start.
    let _ = Command::new("sh")
        .args(["-c", "rm -rf -- \"$@\"; exit 101", "sh"])
        .args(open_temporary_folders())
        .exec();
    exit(101)
}

/// The folders of the `tempfile` crate, right below the temporary directory, in which this process
/// has a file open: the ones of its profiles. None on a system without `/proc`.
fn open_temporary_folders() -> BTreeSet<PathBuf> {
    let root = temp_dir();
    let open = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten();
    open.filter_map(|entry| {
        let file = fs::read_link(entry.path()).ok()?;
        let folder = file.strip_prefix(&root).ok()?.iter().next()?;
        let made_by_tempfile = folder.to_str()?.starts_with(".tmp");
        made_by_tempfile.then(|| root.join(folder))
    })
    .collect()
}
