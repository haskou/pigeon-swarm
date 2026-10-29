// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

// PS-758 (ADR 0001 section 2.5, amendment A2): the raw access to the seed
// bytes is `pub(crate)` and takes the creation flow's token; a dependent crate
// cannot read the 64 canonical bytes.
fn read(seed: &Seed) -> usize {
    seed.canonical_bytes().len()
}

fn main() {
    let _ = read;
}
