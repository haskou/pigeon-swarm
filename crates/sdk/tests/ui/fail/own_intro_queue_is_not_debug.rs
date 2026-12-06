// SPDX-License-Identifier: AGPL-3.0-only
//! An `OwnIntroQueue` has no `Debug` and no `Clone`: it holds a
//! reference to the device authentication key, so it is never formatted
//! into a log line or an error text and never copied out of the borrow.
use pigeon_sdk::port::OwnIntroQueue;

fn formatted(queue: &OwnIntroQueue) -> String {
    format!("{queue:?}")
}

fn copied(queue: &OwnIntroQueue) -> OwnIntroQueue {
    queue.clone()
}

fn main() {}
