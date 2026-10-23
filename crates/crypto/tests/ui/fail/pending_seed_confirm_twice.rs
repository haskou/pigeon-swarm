// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

// ADR 0001 section 2.5 test (e): `confirm` takes `self` by value, so a second
// attempt against the same seed does not compile (a failed confirmation
// restarts with a new seed from `creation::begin`).
fn twice(pending: PendingSeed) {
    let _ = pending.confirm("abcd");
    let _ = pending.confirm("abcd");
}

fn main() {
    let _ = twice;
}
