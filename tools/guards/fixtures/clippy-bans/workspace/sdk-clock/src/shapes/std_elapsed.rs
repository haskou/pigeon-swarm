// SPDX-License-Identifier: AGPL-3.0-only
//! Elapsed on a std Instant that a dependency returns and no line spells (case 20).

pub fn plant() {
    let started = clock_producer::started();
    let _ = started.elapsed();
}
