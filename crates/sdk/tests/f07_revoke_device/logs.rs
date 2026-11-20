// SPDX-License-Identifier: AGPL-3.0-only
//! The logs of the devices: every `tracing` event and span the product code
//! (the `sdk`, `core`, `crypto`, `store` and the libp2p stack under them)
//! emits in this process, at `DEBUG` and above, kept as text. The nodes are
//! other processes and their logs are read from their pipes
//! (`NodeProcess::log_bytes`); this is the other half of the place "logs" of
//! the canary scan (spec section 7.3).
//!
//! One subscriber per process, installed once. The text of an event holds its
//! target and its fields as `Debug` renders them, which is the most a log line of
//! the product could show.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    fmt::Debug,
    io::Write as _,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

/// The text of every event so far.
fn buffer() -> &'static Mutex<Vec<u8>> {
    static BUFFER: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    BUFFER.get_or_init(|| Mutex::new(Vec::new()))
}

/// Writes `field = value` pairs into the buffer.
struct FieldWriter(Vec<u8>);

impl Visit for FieldWriter {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

struct Capture {
    next_span: AtomicU64,
}

impl Capture {
    fn keep(target: &str, writer: &FieldWriter) {
        let mut text = buffer().lock().unwrap();
        text.extend_from_slice(target.as_bytes());
        text.extend_from_slice(&writer.0);
        text.push(b'\n');
    }
}

impl Subscriber for Capture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::DEBUG
    }

    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        let mut writer = FieldWriter(Vec::new());
        attributes.record(&mut writer);
        Self::keep(attributes.metadata().target(), &writer);
        Id::from_u64(self.next_span.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        let mut writer = FieldWriter(Vec::new());
        values.record(&mut writer);
        Self::keep("span", &writer);
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut writer = FieldWriter(Vec::new());
        event.record(&mut writer);
        Self::keep(event.metadata().target(), &writer);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Starts the capture in this process; a second call does nothing.
pub fn install() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let capture = Capture {
            next_span: AtomicU64::new(1),
        };
        // Another subscriber in this process would keep its place and the scene
        // would read an empty capture: that is refused here, not scanned.
        tracing::subscriber::set_global_default(capture)
            .expect("no other subscriber of this process holds the place of the capture");
    });
}

/// Everything captured so far.
pub fn bytes() -> Vec<u8> {
    buffer().lock().unwrap().clone()
}
