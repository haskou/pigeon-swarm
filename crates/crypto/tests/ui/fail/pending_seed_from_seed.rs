// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;
use pigeon_crypto::seed::Seed;

// ADR 0001 section 2.5 test (b): there is no `From<Seed>` (nor any other
// constructor outside the creation module).
fn build(seed: Seed) -> PendingSeed {
    PendingSeed::from(seed)
}

fn main() {
    let _ = build;
}
