// SPDX-License-Identifier: AGPL-3.0-only
//! The outbound places of a connection that a node gives to the streams of a circuit relay
//! (networks design section 4.3.5, rule B1), so that the relay adds nothing to the stream
//! limit of the connection.

use tokio::sync::OwnedSemaphorePermit;

/// Outbound places that no bulk stream can take while this lives. Dropped, they are free
/// again at once: the stream of the relay is not one that the other end holds unread.
pub struct RelayPlaces {
    _held: OwnedSemaphorePermit,
}

impl RelayPlaces {
    pub(super) const fn new(held: OwnedSemaphorePermit) -> Self {
        Self { _held: held }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use super::super::outbound::OutboundPlaces;

    const STALL: Duration = Duration::from_secs(30);

    /// A stream of the connection that its owner still has keeps the count alive.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_ended_gives_no_place_while_a_stream_of_it_is_kept() {
        let places = Arc::new(OutboundPlaces::new(4, STALL));
        let _stream = places.try_take().expect("a place");
        assert!(places.try_take_for_relay(1).is_some());

        places.end_with_connection();

        assert!(places.try_take_for_relay(1).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_place_of_a_stream_that_may_stand_unread_comes_back_after_the_stall_timeout() {
        let places = Arc::new(OutboundPlaces::new(1, STALL));
        drop(places.try_take().expect("a place"));
        assert!(places.try_take_for_relay(1).is_none());
        tokio::time::advance(Duration::from_millis(29_999)).await;
        assert!(places.try_take_for_relay(1).is_none());

        tokio::time::advance(Duration::from_millis(1)).await;

        assert!(places.try_take_for_relay(1).is_some());
    }
}
