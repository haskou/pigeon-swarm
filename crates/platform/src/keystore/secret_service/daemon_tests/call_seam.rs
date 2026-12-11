// SPDX-License-Identifier: AGPL-3.0-only
//! The pause of the daemon tests that act on the store inside one operation: a test plants a
//! pause for one method,
//! and the seam of `Bus::call` runs it once, on the worker thread of the operation,
//! right before the first call of that method is sent. A test can also record the
//! methods of every call sent. The hooks are installed into the call seam of
//! `pigeon-secret-bus` (feature `test-support`, which no product build enables)
//! when a test plants or records.
//!
//! A repeat of a first call on its race answer (ADR 0008 section 2.7 Create) is recorded apart,
//! in the repeats, and prints one stderr line
//! with its method name: the recorded calls stay the calls whose answers the
//! operation used, so a race under load cannot fail a test of the call order.

use std::cell::Cell;
use std::sync::Mutex;

/// A pause the seam runs once.
type Pause = Box<dyn FnOnce() + Send>;

/// The method the planted pause waits for, and the pause.
static PLANTED: Mutex<Option<(&'static str, Pause)>> = Mutex::new(None);

/// The methods of the calls sent since [`start_recording`], in order; `None`
/// while nothing records.
static RECORDED: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// The methods of the repeats sent since [`start_recording`], in order; `None`
/// while nothing records.
static REPEATS: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// The method the planted repeat pause waits for, and the pause.
static PLANTED_BEFORE_A_REPEAT: Mutex<Option<(&'static str, Pause)>> = Mutex::new(None);

/// The stderr line of a repeat; a run under load counts these lines.
const REPEAT_LINE: &str = "secret-service first-call race repeat:";

thread_local! {
    /// Set by [`record_a_repeat_and_run_its_pause`] for the send that follows it on
    /// the same worker thread, so that send is not recorded as a call.
    static SENDING_A_REPEAT: Cell<bool> = const { Cell::new(false) };
}

/// Installs the two hooks below into the call seam of the bus, once per process.
fn install_the_hooks() {
    pigeon_secret_bus::call_seam::install_for_a_test(
        record_and_run_the_pause_before,
        record_a_repeat_and_run_its_pause,
    );
}

/// Records `method` if a test records, then runs the planted pause once, if a test
/// planted one for `method`.
fn record_and_run_the_pause_before(method: &str) {
    if SENDING_A_REPEAT.replace(false) {
        return;
    }
    if let Some(recorded) = RECORDED.lock().expect("the record lock").as_mut() {
        recorded.push(method.to_owned());
    }
    let pause = take_the_pause_for(&PLANTED, method);
    if let Some(pause) = pause {
        pause();
    }
}

/// Prints the repeat line, records `method` as a repeat if a test records, runs the
/// repeat pause once if a test planted one for `method`, and marks the send that
/// follows as a repeat.
fn record_a_repeat_and_run_its_pause(method: &str) {
    eprintln!("{REPEAT_LINE} {method}");
    if let Some(repeats) = REPEATS.lock().expect("the repeat lock").as_mut() {
        repeats.push(method.to_owned());
    }
    let pause = take_the_pause_for(&PLANTED_BEFORE_A_REPEAT, method);
    if let Some(pause) = pause {
        pause();
    }
    SENDING_A_REPEAT.set(true);
}

/// The pause in `planted` if it waits for `method`; any other pause stays.
fn take_the_pause_for(
    planted: &Mutex<Option<(&'static str, Pause)>>,
    method: &str,
) -> Option<Pause> {
    let mut planted = planted.lock().expect("the pause lock");
    match planted.take() {
        Some((awaited, pause)) if awaited == method => Some(pause),
        other => {
            *planted = other;
            None
        }
    }
}

/// Plants `pause` for the next call of `method` in this process.
pub(super) fn plant_pause_before(method: &'static str, pause: impl FnOnce() + Send + 'static) {
    install_the_hooks();
    *PLANTED.lock().expect("the pause lock") = Some((method, Box::new(pause)));
}

/// Plants `pause` for the next repeat of `method` in this process.
pub(super) fn plant_pause_before_the_repeat(
    method: &'static str,
    pause: impl FnOnce() + Send + 'static,
) {
    install_the_hooks();
    *PLANTED_BEFORE_A_REPEAT.lock().expect("the pause lock") = Some((method, Box::new(pause)));
}

/// Records the method of every call and of every repeat from now on, from empty
/// lists.
pub(super) fn start_recording() {
    install_the_hooks();
    *RECORDED.lock().expect("the record lock") = Some(Vec::new());
    *REPEATS.lock().expect("the repeat lock") = Some(Vec::new());
}

/// The methods of the repeats recorded since [`start_recording`], in order;
/// recording of repeats stops.
pub(super) fn take_the_recorded_repeats() -> Vec<String> {
    REPEATS
        .lock()
        .expect("the repeat lock")
        .take()
        .expect("a test started recording")
}

/// The methods recorded since [`start_recording`], in order; recording stops.
pub(super) fn take_the_recorded_calls() -> Vec<String> {
    RECORDED
        .lock()
        .expect("the record lock")
        .take()
        .expect("a test started recording")
}

/// Removes a pause that never ran, and says whether there was one.
pub(super) fn take_the_unrun_pause() -> bool {
    PLANTED.lock().expect("the pause lock").take().is_some()
}

/// Removes a repeat pause that never ran, and says whether there was one.
pub(super) fn take_the_unrun_repeat_pause() -> bool {
    PLANTED_BEFORE_A_REPEAT
        .lock()
        .expect("the pause lock")
        .take()
        .is_some()
}
