// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;
use pigeon_crypto::seed::Seed;

// ADR 0001 section 2.5 test (b): the fields are private, so a client cannot
// assemble a `PendingSeed` around a seed of its own choosing.
fn build(seed: Seed) -> PendingSeed {
    PendingSeed {
        seed,
        group: 0,
        displayed: false,
    }
}

fn main() {
    let _ = build;
}
