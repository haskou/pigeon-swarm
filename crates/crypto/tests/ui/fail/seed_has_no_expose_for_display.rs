// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

// ADR 0001 section 2.5 test (c): only a `PendingSeed` of the creation flow can
// be displayed; a parsed or provisioned `Seed` has no display function.
fn show(seed: &mut Seed) {
    let _ = seed.expose_for_display(|text| text.len());
}

fn main() {
    let _ = show;
}
