// SPDX-License-Identifier: AGPL-3.0-only
//! A held sidecar lock (made only by `LockSidecar::try_lock`) has no default value: only its one minting call makes one.
use pigeon_fsio::lock::HeldSidecar;

fn needs_default<T: Default>() {}

fn main() {
    needs_default::<HeldSidecar>();
}
