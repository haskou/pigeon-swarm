// SPDX-License-Identifier: AGPL-3.0-only
//! A watch on everything a node of a test logs at `info` and above, and the
//! values it must never print (card PS-617, SL-T610 A36, ADR 0025 §2.6.7, ADR
//! 0014 §2.10).
//!
//! **One watch for every linking test.** The first [`IntroNode`] of a test
//! process installs the node's own subscriber (`pigeon_node::logging`, the one
//! `main` installs) as the global default, writing to a buffer. Every real
//! [`Invitation`] registers the values it stands for ([`plant_bytes`]), and
//! when an [`IntroNode`] is dropped its [`Watch`] searches the whole buffer for
//! each of them in every form a log call could print
//! (`pigeon_crypto::log_forms`). A test cannot forget the check, and a node that
//! prints a temporary account, a queue key, a key or a bundle field fails the
//! test that made it print.
//!
//! [`IntroNode`]: super::intro_node::IntroNode
//! [`Invitation`]: super::linking::Invitation
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    io::Write,
    sync::{Arc, Mutex, Once},
};

use pigeon_crypto::log_forms::{self, Leak, Watched};
use pigeon_node::logging;
use tracing_subscriber::fmt::MakeWriter;

/// The collected log output of the process.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'w> MakeWriter<'w> for Buffer {
    type Writer = Self;

    fn make_writer(&'w self) -> Self::Writer {
        self.clone()
    }
}

static INSTALL: Once = Once::new();
static OUTPUT: Mutex<Option<Buffer>> = Mutex::new(None);
static PLANTED: Mutex<Vec<Watched>> = Mutex::new(Vec::new());

/// Installs the watch once per process. A test process whose global subscriber
/// is already taken keeps its own, and its watch then reads an empty buffer.
pub fn install() {
    INSTALL.call_once(|| {
        let buffer = Buffer::default();
        *OUTPUT.lock().unwrap() = Some(buffer.clone());
        let _ = tracing::subscriber::set_global_default(logging::subscriber(buffer, Some("info")));
    });
}

/// Registers a value that must never be logged, in every form
/// `pigeon_crypto::log_forms` knows (its first and last twelve bytes each).
pub fn plant_bytes(label: &str, bytes: &[u8]) {
    PLANTED.lock().unwrap().push(Watched::bytes(label, bytes));
}

/// Registers a value by the exact texts a log could print it as.
pub fn plant_forms(label: &str, forms: &[String]) {
    let texts: Vec<&str> = forms.iter().map(String::as_str).collect();
    PLANTED.lock().unwrap().push(Watched::given(label, &texts));
}

/// What the node logged so far at `info` and above.
pub fn output() -> String {
    OUTPUT
        .lock()
        .unwrap()
        .as_ref()
        .map(|buffer| String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned())
        .unwrap_or_default()
}

/// Runs `scenario` under a subscriber of the node's own that keeps every level
/// down to `trace` for this thread only, and returns what it logged. Stricter
/// than the watch of the whole process, which reads `info` and above. Thread
/// local on purpose: the process already has the global subscriber of the
/// watch, so a scenario that logs from another thread is read by the watch (at
/// `info` and above), and a scenario run here must be synchronous.
pub fn capture_everything<R>(scenario: impl FnOnce() -> R) -> (R, String) {
    let buffer = Buffer::default();
    let subscriber = logging::subscriber(buffer.clone(), Some("trace"));
    let result = tracing::subscriber::with_default(subscriber, scenario);
    let text = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
    (result, text)
}

/// Every value planted so far that `output` holds, with the form it was in.
pub fn leaks_in(output: &str) -> Vec<Leak> {
    log_forms::leaks(output, &PLANTED.lock().unwrap())
}

/// Panics with the label and form of every planted value the log holds.
pub fn assert_clean() {
    let found = leaks_in(&output());
    assert!(
        found.is_empty(),
        "the node logged at info or above what must never be logged: {found:?}"
    );
}

/// Held by an `IntroNode`: checks the log when the node is dropped, unless the
/// test is already failing.
pub struct Watch;

impl Watch {
    /// Installs the watch (once) and starts it.
    pub fn start() -> Self {
        install();
        Self
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_clean();
        }
    }
}
