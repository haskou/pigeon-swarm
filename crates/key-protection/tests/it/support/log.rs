// SPDX-License-Identifier: AGPL-3.0-only
//! A capture of the log events one closure emits, on its own thread: what a
//! test reads to prove that the crate warned (or stayed silent).

use std::sync::{Arc, Mutex};

use tracing::{
    Event, Level, Metadata,
    field::{Field, Visit},
    span,
    subscriber::{Interest, Subscriber, with_default},
};

/// One event: its level and the text of its message and fields.
#[derive(Debug, Clone)]
pub struct Logged {
    pub level: Level,
    pub text: String,
}

struct Text<'text>(&'text mut String);

impl Visit for Text<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        write!(self.0, "{}={value:?} ", field.name()).unwrap();
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Logged>>>);

impl Subscriber for Capture {
    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut text = String::new();
        event.record(&mut Text(&mut text));
        self.0.lock().unwrap().push(Logged {
            level: *event.metadata().level(),
            text,
        });
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// Runs `run` and returns its result with every event it logged, at every level.
pub fn capture<R>(run: impl FnOnce() -> R) -> (R, Vec<Logged>) {
    let capture = Capture::default();
    let result = with_default(capture.clone(), run);
    let events = capture.0.lock().unwrap().clone();
    (result, events)
}
