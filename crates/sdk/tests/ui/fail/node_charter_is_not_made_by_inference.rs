// SPDX-License-Identifier: AGPL-3.0-only
//! A crate that cannot name the node charter cannot have one inferred from the signature of the
//! draw either: the charter implements no constructor trait, so `Default` is not satisfied
//! (E0277).

fn made_by_inference<Charter: Default, Nonce>(_draw: fn(&Charter) -> Nonce) -> Charter {
    Charter::default()
}

fn main() {
    let charter = made_by_inference(pigeon_crypto::random::node_challenge_nonce);
    let _ = pigeon_crypto::random::node_challenge_nonce(&charter);
}
