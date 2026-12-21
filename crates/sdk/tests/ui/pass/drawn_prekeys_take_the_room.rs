// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes: the cap arithmetic makes the room, the draw takes it and the signature
//! takes what was drawn. The control of the `publication_room_*` and
//! `draw_one_time_prekeys_takes_a_room` failures.
use pigeon_core::{
    account::BatchSigner,
    registration::{PublicationRoom, draw_one_time_prekeys, sign_drawn_one_time_prekeys},
};
use pigeon_crypto::prekeys::PrivatePrekeys;

fn probe(signer: &BatchSigner<'_>, private: &mut PrivatePrekeys) {
    let held = private.one_time_prekey_ids().len();
    if let Ok(room) = PublicationRoom::check(held, 7) {
        if let Ok(drawn) = draw_one_time_prekeys(room, &[], &|_| false) {
            let _ = sign_drawn_one_time_prekeys(signer, private, b"a node", 1, drawn);
        }
    }
    let room = PublicationRoom::up_to(held, 7);
    let _ = draw_one_time_prekeys(room, &[], &|_| false);
}

fn main() {}
