// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes: the cap arithmetic makes the room and a batch takes it. The control of
//! the `publication_room_*`, `one_time_prekey_batch_takes_a_count` and `signed_batch_takes_a_count`
//! failures.
use pigeon_core::{
    account::BatchSigner,
    registration::{PublicationRoom, one_time_prekey_batch, signed_batch},
};
use pigeon_crypto::prekeys::PrivatePrekeys;

fn probe(signer: &BatchSigner<'_>, private: &mut PrivatePrekeys) {
    let held = private.one_time_prekey_ids().len();
    if let Ok(room) = PublicationRoom::check(held, 7) {
        let _ = one_time_prekey_batch(signer, private, b"a node", 1, room, &|_| false);
    }
    let room = PublicationRoom::up_to(held, 7);
    let _ = signed_batch(signer, b"a node", 2, &[], room, &|_| false);
}

fn main() {}
