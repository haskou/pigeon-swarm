// SPDX-License-Identifier: AGPL-3.0-only
// The witness has a private field: a struct expression cannot name an account
// of the caller's choice (twin:
// `creation_witness_twins::the_confirmation_gives_the_witness`).
use pigeon_crypto::creation::CreationWitness;
use pigeon_crypto::identity::IdentityPublicKey;

fn by_literal(identity: IdentityPublicKey) -> CreationWitness {
    CreationWitness { identity }
}

fn main() {
    let _ = by_literal;
}
