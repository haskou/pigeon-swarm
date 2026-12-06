// SPDX-License-Identifier: AGPL-3.0-only
//! A subscriber that keeps every event and every span field of the process, at every level and from
//! every thread, as text: the most a log line of the product could show. What the text may hold is
//! decided by `pigeon_crypto::log_forms`. The unit tests of `pigeon-sdk` have their own copy in
//! `src/profile/tests/log_capture.rs`, which an integration test cannot reach.

use std::{
    fmt::Write as _,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use pigeon_crypto::log_forms::{self, Leak, Watched};
use tracing::{Event, Metadata, field::Visit, span};

#[derive(Clone, Default)]
pub struct Capture {
    lines: Arc<Mutex<Vec<String>>>,
    last_span: Arc<AtomicU64>,
}

struct FieldText<'text>(&'text mut String);

impl Visit for FieldText<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

impl Capture {
    /// The capture as the global subscriber: a process has one, so the test runs under nextest,
    /// one process per test.
    pub fn install() -> Self {
        let capture = Self::default();
        tracing::subscriber::set_global_default(capture.clone()).expect(
            "a global subscriber is already set: run the test under nextest, one process per test",
        );
        capture
    }

    /// Everything captured so far, one line per event or span.
    pub fn text(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }

    /// Forgets what was captured so far.
    pub fn clear(&self) {
        self.lines.lock().unwrap().clear();
    }

    /// The watched values that the captured text shows.
    pub fn leaks(&self, watched: &[Watched]) -> Vec<Leak> {
        log_forms::leaks(&self.text(), watched)
    }

    fn keep(&self, record: impl FnOnce(&mut FieldText<'_>)) {
        let mut text = String::new();
        record(&mut FieldText(&mut text));
        self.lines.lock().unwrap().push(text);
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        self.keep(|text| attributes.record(text));
        span::Id::from_u64(self.last_span.fetch_add(1, Ordering::Relaxed) + 1)
    }
    fn record(&self, _: &span::Id, values: &span::Record<'_>) {
        self.keep(|text| values.record(text));
    }
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        self.keep(|text| event.record(text));
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}
