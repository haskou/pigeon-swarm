// SPDX-License-Identifier: AGPL-3.0-only
//! One recorded attempt reaches one `create`: the attempt moves into the first
//! call (PS-967, SL-HOLD-PS967 T2).
use pigeon_platform::keystore::{FactorSource, NewKey, RecordedAttempt, T1Value};

fn create_twice(source: &dyn FactorSource, attempt: RecordedAttempt<'_>, value: &T1Value) {
    let _first = source.create(NewKey::Stored { attempt, value });
    let _second = source.create(NewKey::Stored { attempt, value });
}

fn main() {
    let _ = create_twice;
}
