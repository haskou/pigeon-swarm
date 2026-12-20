// SPDX-License-Identifier: AGPL-3.0-only
//! The batches of one-time prekeys that tests draw and sign. The product draws first and signs
//! once the node's peer id is proved ([`draw_one_time_prekeys`], [`sign_drawn_batch`]); a test that
//! only needs a signed batch calls these two, which serve the tests of other crates and are absent
//! from a product build.

use pigeon_crypto::prekeys::{PrivateOneTimePrekeys, PrivatePrekeys};
use pigeon_proto::directory::{OneTimePrekey, PrekeyBatch};

use super::{
    PublicationRoom, draw_one_time_prekeys, sign_drawn_batch, sign_drawn_one_time_prekeys,
};
use crate::{account::BatchSigner, error::CoreError};

/// A batch of the keys that `again` keeps and the ones drawn for `room`, signed as batch number
/// `sequence` for `node_peer_id`, with the private halves of the new keys only. `is_used` tells
/// the ids the draw must keep clear of.
///
/// # Errors
/// As [`draw_one_time_prekeys`] and [`sign_drawn_batch`].
pub fn draw_and_sign(
    signer: &BatchSigner<'_>,
    node_peer_id: &[u8],
    sequence: u64,
    again: &[OneTimePrekey],
    room: PublicationRoom,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError> {
    let drawn = draw_one_time_prekeys(room, again, is_used)?;
    sign_drawn_batch(signer, node_peer_id, sequence, drawn)
}

/// A first batch of the keys that `room` allows, signed as batch number `sequence` for
/// `node_peer_id`, with the private halves added to `private`.
///
/// # Errors
/// As [`draw_one_time_prekeys`] and [`sign_drawn_one_time_prekeys`].
pub fn first_batch(
    signer: &BatchSigner<'_>,
    private: &mut PrivatePrekeys,
    node_peer_id: &[u8],
    sequence: u64,
    room: PublicationRoom,
) -> Result<PrekeyBatch, CoreError> {
    let drawn = draw_one_time_prekeys(room, &[], &|_| false)?;
    sign_drawn_one_time_prekeys(signer, private, node_peer_id, sequence, drawn)
}
