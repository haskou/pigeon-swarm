// SPDX-License-Identifier: AGPL-3.0-only
// `confirm` takes the pending seed by value: one seed, one confirmation, one
// witness (twin: `creation_witness_twins::the_confirmation_gives_the_witness`).
use pigeon_crypto::creation::{CreationWitness, PendingSeed};
use pigeon_crypto::error::ConfirmError;
use pigeon_crypto::seed::Seed;

fn two_witnesses(
    pending: PendingSeed,
) -> (
    Result<(Seed, CreationWitness), ConfirmError>,
    Result<(Seed, CreationWitness), ConfirmError>,
) {
    (pending.confirm("abcd"), pending.confirm("abcd"))
}

fn main() {
    let _ = two_witnesses;
}
