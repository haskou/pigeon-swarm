// SPDX-License-Identifier: AGPL-3.0-only
//! A held sidecar lock (made only by `LockSidecar::try_lock`) cannot be duplicated, so one value reaches one use.
use pigeon_fsio::lock::HeldSidecar;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<HeldSidecar>();
}
