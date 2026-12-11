// SPDX-License-Identifier: AGPL-3.0-only
//! One opened sidecar makes at most one held lock: `try_lock` takes it by
//! value, so a second lock attempt on the same open file does not compile.
use pigeon_fsio::lock::LockSidecar;

fn probe(sidecar: LockSidecar) {
    let _ = sidecar.try_lock();
    let _ = sidecar.try_lock();
}

fn main() {}
