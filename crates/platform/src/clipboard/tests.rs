// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the write path on a recording sink (no display needed) and of the
//! signature of the one function. One test writes to the real pasteboard and
//! reads it back: it replaces what the pasteboard holds, so it runs only when
//! asked for, on Linux only where an X display exists.

use super::*;

/// A pasteboard that records every text and fails the writes that the test scripts.
#[derive(Default)]
struct Recorder {
    written: Vec<String>,
    failures: Vec<arboard::Error>,
}

impl Recorder {
    fn set_text(&mut self, text: &str) -> Result<(), arboard::Error> {
        if let Some(error) = self.failures.pop() {
            return Err(error);
        }
        self.written.push(text.to_owned());
        Ok(())
    }
}

fn connect_once(opened: &mut u32) -> impl FnOnce() -> Result<Recorder, arboard::Error> + '_ {
    move || {
        *opened += 1;
        Ok(Recorder::default())
    }
}

fn recorder_failing_with(error: arboard::Error) -> Recorder {
    Recorder {
        written: Vec::new(),
        failures: vec![error],
    }
}

fn written_by(held: Option<&Recorder>) -> Vec<String> {
    held.map(|sink| sink.written.clone()).unwrap_or_default()
}

#[test]
fn the_first_write_opens_a_connection_and_sets_exactly_the_text() {
    let mut held = None;
    let mut opened = 0;

    let result = write_through(
        &mut held,
        connect_once(&mut opened),
        Recorder::set_text,
        "node-id-text",
    );

    assert_eq!(result, Ok(()));
    assert_eq!(opened, 1);
    assert_eq!(written_by(held.as_ref()), ["node-id-text"]);
}

#[test]
fn a_second_write_reuses_the_connection_and_replaces_the_text() {
    let mut held = None;
    let mut opened = 0;
    write_through(
        &mut held,
        connect_once(&mut opened),
        Recorder::set_text,
        "first",
    )
    .unwrap();

    let result = write_through(
        &mut held,
        connect_once(&mut opened),
        Recorder::set_text,
        "second",
    );

    assert_eq!(result, Ok(()));
    assert_eq!(opened, 1);
    assert_eq!(written_by(held.as_ref()), ["first", "second"]);
}

#[test]
fn a_failed_connection_holds_nothing_and_reports_the_fault() {
    let mut held: Option<Recorder> = None;

    let result = write_through(
        &mut held,
        || Err(arboard::Error::ClipboardNotSupported),
        Recorder::set_text,
        "text",
    );

    assert_eq!(result, Err(ClipboardFault::Unavailable));
    assert!(held.is_none());
}

#[test]
fn a_failed_write_drops_the_connection_so_the_next_write_connects_again() {
    let mut held = Some(recorder_failing_with(arboard::Error::ClipboardNotSupported));
    let mut opened = 0;

    let failed = write_through(
        &mut held,
        connect_once(&mut opened),
        Recorder::set_text,
        "text",
    );
    assert_eq!(failed, Err(ClipboardFault::Unavailable));
    assert!(held.is_none());
    assert_eq!(opened, 0);

    let retried = write_through(
        &mut held,
        connect_once(&mut opened),
        Recorder::set_text,
        "text",
    );
    assert_eq!(retried, Ok(()));
    assert_eq!(opened, 1);
    assert_eq!(written_by(held.as_ref()), ["text"]);
}

#[test]
fn the_write_function_takes_a_str_and_gives_back_only_a_fault() {
    let _: fn(&str) -> Result<(), ClipboardFault> = write_public_text;
}

#[cfg(target_os = "linux")]
#[test]
fn without_a_display_the_write_reports_that_there_is_no_pasteboard() {
    if std::env::var_os("DISPLAY").is_some() {
        return;
    }

    assert_eq!(
        write_public_text("a public value"),
        Err(ClipboardFault::Unavailable)
    );
}

#[test]
#[ignore = "replaces what the real pasteboard holds; on Linux it needs DISPLAY set"]
fn the_text_reaches_the_real_pasteboard() {
    #[cfg(target_os = "linux")]
    assert!(std::env::var_os("DISPLAY").is_some(), "DISPLAY is not set");
    let text = "a public value";

    let result = write_public_text(text);

    assert_eq!(result, Ok(()));
    // On X11 the server confirms that this process owns the selection; the
    // library then returns the process's own copy of the text. So this test does
    // not cover delivery to another program there.
    let mut reader = arboard::Clipboard::new().unwrap();
    assert_eq!(reader.get_text().unwrap(), text);
}
