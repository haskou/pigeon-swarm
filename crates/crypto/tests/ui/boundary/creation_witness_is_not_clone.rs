// SPDX-License-Identifier: AGPL-3.0-only
// One creation signs one first list: the witness cannot be copied (twin:
// `creation_witness_twins::the_first_list_spends_the_witness`).
use pigeon_crypto::creation::CreationWitness;

fn copy(witness: CreationWitness) -> CreationWitness {
    witness.clone()
}

fn main() {
    let _ = copy;
}
