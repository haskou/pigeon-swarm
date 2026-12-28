// SPDX-License-Identifier: AGPL-3.0-only
//! The reads that copy a stored block: each byte once, in order, and none that
//! asks for more than the block has left.

use libp2p::futures::FutureExt as _;

use super::{
    super::serve,
    memory_stream::{Then, stream},
    stand_in::{Call, Object, Shelf},
};

#[test]
fn a_block_is_read_once_and_no_read_reaches_past_its_end() {
    // One block of 64 KiB and a byte: a full read, then one of a single byte.
    let object = Object::new(1, 17, 65_537);
    let shelf = Shelf::of(&[&object]);
    let (stream, other) = stream(object.range_request(0, 1), Then::End);
    // Room for this answer alone, so a copy that never ends stops here.
    other.set_room(object.answer(0, 1).len());
    let result = serve(stream, &shelf).now_or_never();
    let reads: Vec<_> = shelf
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::Read { offset, len, .. } => Some((offset, len)),
            _ => None,
        })
        .collect();
    assert_eq!(reads, [(0, 65_536), (65_536, 1)]);
    assert!(matches!(result, Some(Ok(()))), "{result:?}");
}
