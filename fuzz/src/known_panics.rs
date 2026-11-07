// SPDX-License-Identifier: AGPL-3.0-only
//! The known-panic table (crash rule, LOW row; `docs/security/fuzzing.md`, "Known panics") and the
//! panic hook that applies it.
//!
//! A row is one exact place in `zbus`: its version, the file inside the crate and the line. A panic at
//! a row, on the adapter's worker thread (an unnamed thread other than the fuzzing thread: a target
//! started by libFuzzer runs on a thread that std never named, so the hook records the thread it was
//! installed on and excludes it; the fake bus names its own), returns from the hook and unwinds to the
//! adapter's scope join, which the
//! adapter maps to `Temporary(Unclassified)`. Every other panic goes on to the hook that was installed
//! before (libFuzzer's, which aborts). The table is closed: a new row is a reviewed change with a
//! reproducing input ([`KnownPanic::reproducing_input`], case 24), and a bump of `zbus` leaves every row
//! stale, so each panic aborts again until the rows are measured anew.

use std::panic::{self, Location, PanicHookInfo};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, ThreadId};

/// One known panic site.
#[derive(Debug)]
pub struct KnownPanic {
    /// The finding it belongs to (`docs/security/fuzzing.md`).
    pub finding: &'static str,
    /// The exact `zbus` version of the site.
    pub zbus_version: &'static str,
    /// The file inside the crate, from its root (`src/...`).
    pub file: &'static str,
    /// The line of the panic.
    pub line: u32,
    /// A `secret_service_reply` input that reaches it.
    pub reproducing_input: &'static [u8],
    /// How often the hook let it unwind in this process.
    pub hits: AtomicUsize,
}

/// The rows. F1: a first handshake answer that starts with a line feed indexes `recv_buffer[lf_index -
/// 1]` with `lf_index` zero (`zbus` 6.2.1, `connection/handshake/common.rs` line 120): an overflow under
/// debug assertions, an index out of bounds without them; the reply comes from a peer of the same
/// user, which can already read the item.
pub static KNOWN_PANICS: [KnownPanic; 1] = [KnownPanic {
    finding: "F1",
    zbus_version: "6.2.1",
    file: "src/connection/handshake/common.rs",
    line: 120,
    // Operation `raw_output` (3), step 0 (the SASL answer), no knobs, then a line feed.
    reproducing_input: &[3, 0, 0, b'\n'],
    hits: AtomicUsize::new(0),
}];

impl KnownPanic {
    /// Whether a panic at `file`, `line` is this row: the file must end with
    /// `zbus-<version>/<file>` exactly, and the line must be equal.
    #[must_use]
    pub fn matches(&self, file: &str, line: u32) -> bool {
        let site = format!("zbus-{}/{}", self.zbus_version, self.file);
        line == self.line
            && file
                .strip_suffix(site.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('/'))
    }
}

/// The row a panic at `file`, `line` belongs to, if any.
#[must_use]
pub fn known_row(file: &str, line: u32) -> Option<&'static KnownPanic> {
    KNOWN_PANICS.iter().find(|row| row.matches(file, line))
}

/// The thread the hook was installed on: the fuzzing thread of a target, the thread of a test.
static FUZZING_THREAD: OnceLock<ThreadId> = OnceLock::new();

/// Whether the current thread can be the adapter's worker: unnamed (the worker is spawned by
/// `thread::Builder::new()` with no name) and not the thread the hook was installed on.
fn on_the_adapter_worker() -> bool {
    let current = thread::current();
    current.name().is_none() && FUZZING_THREAD.get() != Some(&current.id())
}

fn known_on_the_worker(location: Option<&Location<'_>>) -> Option<&'static KnownPanic> {
    let location = location?;
    on_the_adapter_worker()
        .then(|| known_row(location.file(), location.line()))
        .flatten()
}

/// Wraps the installed hook: a known row on the worker unwinds silently, anything else goes on to the
/// hook installed before. Call on the fuzzing thread, after libFuzzer installed its hook (the `init` of
/// a target) or at the start of a test; a second call in one process changes nothing.
pub fn install_hook() {
    if FUZZING_THREAD.set(thread::current().id()).is_err() {
        return;
    }
    let earlier = panic::take_hook();
    panic::set_hook(Box::new(move |info: &PanicHookInfo<'_>| {
        if let Some(row) = known_on_the_worker(info.location()) {
            row.hits.fetch_add(1, Ordering::Relaxed);
            return;
        }
        earlier(info);
    }));
}

/// How often each row unwound, in table order.
#[must_use]
pub fn hits() -> Vec<usize> {
    KNOWN_PANICS
        .iter()
        .map(|row| row.hits.load(Ordering::Relaxed))
        .collect()
}
