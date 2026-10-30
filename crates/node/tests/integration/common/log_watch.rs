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
//! each of them in every rendering a log call could use. A test cannot forget
//! the check, and a node that prints a temporary account, a queue key, a key or
//! a bundle field fails the test that made it print.
//!
//! [`IntroNode`]: super::intro_node::IntroNode
//! [`Invitation`]: super::linking::Invitation
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    fmt::Write as _,
    io::Write,
    sync::{Arc, Mutex, Once},
};

use pigeon_node::logging;
use tracing_subscriber::fmt::MakeWriter;

/// How many leading bytes of a value must match for it to count as printed:
/// long enough that two random values never collide, short enough that a value
/// cut short by a `Debug` implementation is still caught.
const MATCH_PREFIX: usize = 12;

/// A value that must not reach a log, in the forms a log call could print it.
pub struct Planted {
    /// What the value is, for the failure.
    pub label: String,
    /// Every rendering to search for.
    pub forms: Vec<String>,
}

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
static PLANTED: Mutex<Vec<Planted>> = Mutex::new(Vec::new());

/// Installs the watch once per process. A test process whose global subscriber
/// is already taken keeps its own, and its watch then reads an empty buffer.
pub fn install() {
    INSTALL.call_once(|| {
        let buffer = Buffer::default();
        *OUTPUT.lock().unwrap() = Some(buffer.clone());
        let _ = tracing::subscriber::set_global_default(logging::subscriber(buffer, Some("info")));
    });
}

/// Every way a log call could render `bytes`, all derived from the leading
/// [`MATCH_PREFIX`] bytes (the whole value if shorter).
pub fn renderings(bytes: &[u8]) -> Vec<String> {
    let head = &bytes[..bytes.len().min(MATCH_PREFIX)];
    let hex = |upper: bool| {
        head.iter()
            .map(|byte| {
                if upper {
                    format!("{byte:02X}")
                } else {
                    format!("{byte:02x}")
                }
            })
            .collect::<String>()
    };
    let decimal = |separator: &str| {
        head.iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(separator)
    };
    let escaped = head.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "\\x{byte:02x}");
        text
    });
    let mut forms = vec![hex(false), hex(true), decimal(", "), decimal(","), escaped];
    if head.iter().all(u8::is_ascii_graphic) {
        forms.push(String::from_utf8_lossy(head).into_owned());
    }
    forms
}

/// The labels of the planted values found in `output`, in any rendering.
pub fn leaked(output: &str, planted: &[Planted]) -> Vec<String> {
    planted
        .iter()
        .flat_map(|value| {
            value
                .forms
                .iter()
                .filter(|form| output.contains(form.as_str()))
                .map(|form| format!("{} as {form}", value.label))
        })
        .collect()
}

/// Every form to search for a value: its first and its last [`MATCH_PREFIX`]
/// bytes, each in every rendering (a log that prints only the end of a value is
/// found too).
pub fn forms_of(bytes: &[u8]) -> Vec<String> {
    let mut forms = renderings(bytes);
    if bytes.len() > MATCH_PREFIX {
        forms.extend(renderings(&bytes[bytes.len() - MATCH_PREFIX..]));
    }
    forms
}

/// Registers a value that must never be logged (see [`forms_of`]).
pub fn plant_bytes(label: &str, bytes: &[u8]) {
    plant_forms(label, forms_of(bytes));
}

/// Registers a value by the exact texts a log could print it as.
pub fn plant_forms(label: &str, forms: Vec<String>) {
    PLANTED.lock().unwrap().push(Planted {
        label: label.to_owned(),
        forms,
    });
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
/// than the watch of the whole process, which reads `info` and above.
pub fn capture_everything<R>(scenario: impl FnOnce() -> R) -> (R, String) {
    let buffer = Buffer::default();
    let subscriber = logging::subscriber(buffer.clone(), Some("trace"));
    let result = tracing::subscriber::with_default(subscriber, scenario);
    let text = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
    (result, text)
}

/// The labels of every value planted so far that `output` holds.
pub fn leaks_in(output: &str) -> Vec<String> {
    leaked(output, &PLANTED.lock().unwrap())
}

/// Panics with the labels of every planted value the log holds.
pub fn assert_clean() {
    let output = output();
    let planted = PLANTED.lock().unwrap();
    let found = leaked(&output, &planted);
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
