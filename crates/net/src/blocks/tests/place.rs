// SPDX-License-Identifier: AGPL-3.0-only
//! The report of progress of the block protocol reaches the stall timeout of a
//! real bulk stream, and the stream that one of two kinds holds.

use std::time::Duration;

use libp2p::futures::future::Either;

use super::{
    super::BlockStream,
    memory_stream::{MemoryStream, Then, stream},
};
use crate::bulk::tests::network::{Network, Setup};

/// One second before the stall timeout of the network.
const LATE: Duration = Duration::from_secs(29);

#[tokio::test(start_paused = true)]
async fn progress_restarts_the_stall_timeout_of_a_bulk_stream() {
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let _asking = network.open_one(0).await;
    let accepted = network.take_accepted().pop().expect("an accepted stream");
    network.advance(LATE).await;
    BlockStream::progress(&accepted);
    network.advance(LATE).await;
    assert_eq!(network.held_in_all(), 1, "58 seconds, a report after 29");
    network.advance(Duration::from_secs(1)).await;
    assert_eq!(network.held_in_all(), 0, "30 seconds after the report");
}

#[test]
fn progress_reaches_the_stream_of_either_kind() {
    type Way = Either<MemoryStream, MemoryStream>;
    for kind in [Way::Left, Way::Right] {
        let (stream, other_end) = stream(Vec::new(), Then::End);
        BlockStream::progress(&kind(stream));
        assert_eq!(other_end.progress(), [0]);
    }
}
