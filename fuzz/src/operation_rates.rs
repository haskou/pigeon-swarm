// SPDX-License-Identifier: AGPL-3.0-only
//! The executions per operation of a `secret_service_reply` run (holder SL-HOLD-PS958-r2, note 6/6:
//! `docs/security/fuzzing.md` reports the rate per operation). libFuzzer prints one rate for the whole
//! target, so the target counts the execs and the time of each operation itself and prints one line on
//! stderr (the run log) at most once a minute:
//!
//! `pigeon-fuzz: operations after <s> s: Available <execs>/<ms> ms, Prepare …, Create …, RawOutput …, Remove …`
//!
//! The rate of an operation is its execs over its own milliseconds; the last line of the log covers the
//! whole run. Only counts and durations are printed: no input byte, no value.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::reply_target::Executed;
use crate::script::Operation;

/// How often the line is printed.
const PRINT_EVERY: Duration = Duration::from_secs(60);

static EXECS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static MILLISECONDS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
/// The start of the run and the time of the last line.
static CLOCK: Mutex<Option<(Instant, Instant)>> = Mutex::new(None);

const fn index_of(operation: Operation) -> usize {
    match operation {
        Operation::Available => 0,
        Operation::Prepare => 1,
        Operation::Create => 2,
        Operation::RawOutput => 3,
        Operation::Remove => 4,
    }
}

/// Counts one exec, and prints the line when the last one is a minute old.
pub fn count(executed: &Executed) {
    let Some(operation) = executed.input.operation else {
        return;
    };
    let index = index_of(operation);
    let took = u64::try_from(executed.took.as_millis()).unwrap_or(u64::MAX);
    EXECS[index].fetch_add(1, Ordering::Relaxed);
    MILLISECONDS[index].fetch_add(took, Ordering::Relaxed);
    let now = Instant::now();
    let mut clock = CLOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (started, printed) = clock.get_or_insert((now, now));
    if now.duration_since(*printed) < PRINT_EVERY {
        return;
    }
    *printed = now;
    let started = *started;
    drop(clock);
    eprintln!("{}", line(now.duration_since(started)));
}

fn line(elapsed: Duration) -> String {
    let counts: Vec<String> = Operation::ALL
        .iter()
        .map(|operation| {
            let index = index_of(*operation);
            format!(
                "{operation:?} {}/{} ms",
                EXECS[index].load(Ordering::Relaxed),
                MILLISECONDS[index].load(Ordering::Relaxed)
            )
        })
        .collect();
    format!(
        "pigeon-fuzz: operations after {} s: {}",
        elapsed.as_secs(),
        counts.join(", ")
    )
}
