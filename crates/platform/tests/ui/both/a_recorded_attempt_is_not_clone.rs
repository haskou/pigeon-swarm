// SPDX-License-Identifier: AGPL-3.0-only
//! A recorded attempt cannot be duplicated, so one record reaches one create (PS-966).
use pigeon_platform::keystore::RecordedAttempt;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<RecordedAttempt>();
}
