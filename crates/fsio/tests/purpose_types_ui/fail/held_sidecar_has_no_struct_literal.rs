// SPDX-License-Identifier: AGPL-3.0-only
//! A held sidecar lock (made only by `LockSidecar::try_lock`) is never built by hand: only its one minting call makes one.
use pigeon_fsio::lock::HeldSidecar;

fn main() {
    let _forged = HeldSidecar {};
}
