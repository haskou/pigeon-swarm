// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

// The seed inside a `PendingSeed` is
// private, so the only way to its text is the one-time `expose_for_display`.
fn take(pending: PendingSeed) {
    let _ = pending.seed;
}

fn main() {
    let _ = take;
}
