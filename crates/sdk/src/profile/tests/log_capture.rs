// SPDX-License-Identifier: AGPL-3.0-only
//! The one capture of the log-secret tests of this crate's unit tests (card
//! PS-1421, holder SL-HOLD-1421-1426, properties P7 and P8), and its canaries.
//! What a captured log may print is decided by
//! [`pigeon_crypto::log_forms`]; this file only records what the product logged.
//!
//! - Every level: `enabled` is always `true`, so a `trace` or `debug` line is
//!   in the capture as well as a `warn`.
//! - Every field: the fields of an event and the fields of a span, given at its
//!   creation or recorded later, are text of the capture. The `fmt` layer
//!   prints the fields of the spans around an event, so a secret in a span
//!   field is a secret in the log.
//! - Every thread: [`Capture::install`] sets the capture as the global
//!   subscriber of the process, so a line logged from a spawned thread or a
//!   blocking task is in it. A process has one global subscriber, so a test
//!   that installs the capture runs in a process of its own: nextest runs one
//!   process per test (`docs/dev.md`), and a second install in a process fails
//!   with a message that says so.

use std::{
    fmt::Write as _,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use pigeon_crypto::log_forms::{self, Leak, Watched};
use tracing::{Event, Level, Metadata, field::Field, field::Visit, span};

/// What the capture holds of one event or one span field.
#[derive(Debug, Clone)]
pub(in crate::profile) struct Entry {
    /// The level of the event, or of the span the fields belong to.
    pub(in crate::profile) level: Level,
    /// The module path that logged it.
    pub(in crate::profile) target: String,
    /// Whether the text is an event (its message and fields) or span fields.
    pub(in crate::profile) is_event: bool,
    /// `name=value` for every field, `value` as its `Debug` text.
    pub(in crate::profile) text: String,
}

/// A subscriber that keeps every event and every span field, at every level.
#[derive(Clone, Default)]
pub(in crate::profile) struct Capture {
    entries: Arc<Mutex<Vec<Entry>>>,
    last_span: Arc<AtomicU64>,
}

struct FieldText<'text>(&'text mut String);

impl Visit for FieldText<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

impl Capture {
    /// A capture that is the global subscriber of this process.
    ///
    /// # Panics
    ///
    /// When the process already has a global subscriber: the test runs under
    /// `cargo nextest`, one process per test.
    pub(in crate::profile) fn install() -> Self {
        let capture = Self::default();
        tracing::subscriber::set_global_default(capture.clone()).expect(
            "a global subscriber is already set: run the test under nextest, one process per test",
        );
        capture
    }

    fn push(&self, level: Level, target: &str, is_event: bool, text: String) {
        self.entries.lock().unwrap().push(Entry {
            level,
            target: target.to_owned(),
            is_event,
            text,
        });
    }

    /// Forgets everything captured so far.
    pub(in crate::profile) fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }

    /// Everything captured so far, in order.
    pub(in crate::profile) fn entries(&self) -> Vec<Entry> {
        self.entries.lock().unwrap().clone()
    }

    /// The texts of the events at `WARN`, in order.
    pub(in crate::profile) fn warnings(&self) -> Vec<String> {
        self.entries()
            .into_iter()
            .filter(|entry| entry.is_event && entry.level == Level::WARN)
            .map(|entry| entry.text)
            .collect()
    }

    /// The whole capture as one text, one line per entry.
    pub(in crate::profile) fn text(&self) -> String {
        self.entries()
            .iter()
            .map(|entry| entry.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The watched values the capture prints, with the form each was found in.
    pub(in crate::profile) fn leaks(&self, watched: &[Watched]) -> Vec<Leak> {
        log_forms::leaks(&self.text(), watched)
    }

    /// Fails the test when the capture prints a watched value.
    pub(in crate::profile) fn assert_prints_none_of(&self, watched: &[Watched]) {
        log_forms::assert_no_leaks(&self.text(), watched);
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        let mut text = String::new();
        attributes.record(&mut FieldText(&mut text));
        let metadata = attributes.metadata();
        self.push(*metadata.level(), metadata.target(), false, text);
        span::Id::from_u64(self.last_span.fetch_add(1, Ordering::Relaxed) + 1)
    }
    fn record(&self, _: &span::Id, values: &span::Record<'_>) {
        let mut text = String::new();
        values.record(&mut FieldText(&mut text));
        // The level and target of the span are not at hand when a field is
        // recorded later; the text is what the search needs.
        self.push(Level::TRACE, "span-record", false, text);
    }
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut text = String::new();
        event.record(&mut FieldText(&mut text));
        let metadata = event.metadata();
        self.push(*metadata.level(), metadata.target(), true, text);
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// The canaries of the capture (P7, P8, P9): each plants a `?value` print where
/// the search must find it, and each runs in a process of its own.
#[cfg(test)]
mod tests {
    use pigeon_crypto::log_forms::Form;

    use super::*;

    /// A 32-byte value with no uniform run, none of its bytes below 0x80 and none
    /// wrapped, so no slice of it is printable ASCII or UTF-8.
    fn planted() -> Vec<u8> {
        (0..32_u8).map(|at| 0x80 + at * 3).collect()
    }

    fn watched() -> [Watched; 1] {
        [Watched::bytes("canary", &planted())]
    }

    fn found_as_decimal_list(capture: &Capture) {
        assert_eq!(
            capture.leaks(&watched()),
            vec![Leak {
                label: "canary".to_owned(),
                form: Form::DecimalList
            }]
        );
    }

    #[test]
    fn a_span_field_of_a_value_is_reported_though_the_event_inside_prints_nothing() {
        let capture = Capture::install();
        tracing::info_span!("work", account = ?planted()).in_scope(|| {
            tracing::info!("an event with no field");
        });
        found_as_decimal_list(&capture);
    }

    #[test]
    fn a_span_field_recorded_after_the_span_was_made_is_reported() {
        let capture = Capture::install();
        let span = tracing::info_span!("work", account = tracing::field::Empty);
        span.record("account", format!("{:?}", planted()));
        found_as_decimal_list(&capture);
    }

    #[test]
    fn a_value_logged_at_every_level_is_reported() {
        let logs: [(&str, fn()); 5] = [
            ("trace", || tracing::trace!(account = ?planted())),
            ("debug", || tracing::debug!(account = ?planted())),
            ("info", || tracing::info!(account = ?planted())),
            ("warn", || tracing::warn!(account = ?planted())),
            ("error", || tracing::error!(account = ?planted())),
        ];
        for (level, log) in logs {
            let capture = Capture::default();
            tracing::subscriber::with_default(capture.clone(), log);
            assert_eq!(capture.leaks(&watched()).len(), 1, "missed {level}");
        }
    }

    #[test]
    fn a_value_logged_from_a_spawned_thread_is_reported() {
        let capture = Capture::install();
        std::thread::spawn(|| tracing::warn!(account = ?planted()))
            .join()
            .unwrap();
        found_as_decimal_list(&capture);
    }

    #[tokio::test]
    async fn a_value_logged_from_a_blocking_task_is_reported() {
        let capture = Capture::install();
        tokio::task::spawn_blocking(|| tracing::warn!(account = ?planted()))
            .await
            .unwrap();
        found_as_decimal_list(&capture);
    }

    #[test]
    fn a_log_of_other_values_reports_nothing() {
        let capture = Capture::install();
        let other: Vec<u8> = (0..32_u8).map(|at| 0x91_u8.wrapping_add(at * 3)).collect();
        tracing::info_span!("work", account = ?other).in_scope(|| {
            tracing::info!(note = ?other, "another value");
        });
        capture.assert_prints_none_of(&watched());
    }
}
