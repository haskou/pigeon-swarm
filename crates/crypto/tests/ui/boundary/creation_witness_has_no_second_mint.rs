// SPDX-License-Identifier: AGPL-3.0-only
// The creation witness is made by the confirmation of a new seed and nowhere
// else (ADR 0028 section 2.2 rule 2; twin:
// `creation_witness_twins::the_confirmation_gives_the_witness`).
use pigeon_crypto::creation::CreationWitness;
use pigeon_crypto::identity::IdentityPublicKey;

fn second_mint(identity: IdentityPublicKey) -> CreationWitness {
    CreationWitness::of_confirmed(identity)
}

fn main() {
    let _ = second_mint;
}
