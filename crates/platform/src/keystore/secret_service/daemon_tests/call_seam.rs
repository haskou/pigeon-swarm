// SPDX-License-Identifier: AGPL-3.0-only
//! The pause of the daemon tests that act on the store inside one operation (holder
//! SL-HOLD-PS966 test T0, ruling SL-ASK-PS966): a test plants a pause for one method,
//! and the seam of `Bus::call` runs it once, on the worker thread of the operation,
//! right before the first call of that method is sent. A test can also record the
//! methods of every call sent (review SL-PS966 item 2). Compiled only in this
//! crate's tests; the product seam is an empty function.

use std::sync::Mutex;

/// A pause the seam runs once.
type Pause = Box<dyn FnOnce() + Send>;

/// The method the planted pause waits for, and the pause.
static PLANTED: Mutex<Option<(&'static str, Pause)>> = Mutex::new(None);

/// The methods of the calls sent since [`start_recording`], in order; `None`
/// while nothing records.
static RECORDED: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// Records `method` if a test records, then runs the planted pause once, if a test
/// planted one for `method`.
pub(in crate::keystore::secret_service) fn record_and_run_the_pause_before(method: &str) {
    if let Some(recorded) = RECORDED.lock().expect("the record lock").as_mut() {
        recorded.push(method.to_owned());
    }
    let pause = {
        let mut planted = PLANTED.lock().expect("the pause lock");
        match planted.take() {
            Some((awaited, pause)) if awaited == method => Some(pause),
            other => {
                *planted = other;
                None
            }
        }
    };
    if let Some(pause) = pause {
        pause();
    }
}

/// Plants `pause` for the next call of `method` in this process.
pub(super) fn plant_pause_before(method: &'static str, pause: impl FnOnce() + Send + 'static) {
    *PLANTED.lock().expect("the pause lock") = Some((method, Box::new(pause)));
}

/// Records the method of every call from now on, from an empty list.
pub(super) fn start_recording() {
    *RECORDED.lock().expect("the record lock") = Some(Vec::new());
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
