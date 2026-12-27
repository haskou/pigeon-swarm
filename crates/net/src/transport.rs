// SPDX-License-Identifier: AGPL-3.0-only
//! The stream limit and the receive windows of a connection (ADR 0021 section
//! 2.14, "transport windows"): one builder per side, [`TransportWindows::node`]
//! for the node and [`TransportWindows::CLIENT`] for the client, each giving the
//! `yamux` configuration and the QUIC configuration of its side. The fuzz harness
//! of the vendored `yamux` drives the same `yamux` configurations.
//!
//! `yamux` credits 256 KiB (`DEFAULT_CREDIT`) to every inbound stream it
//! accepts before `libp2p` has negotiated a protocol on it, so the memory a
//! connection can make the node hold in receive windows is its stream count
//! times that credit. The stream count is [`transport_stream_limit`] (`V`), a
//! function of `--max-streams-per-connection`. `yamux` refuses stream `V + 1`
//! with a go-away: an honest peer then closes the connection, and one that
//! ignores the go-away keeps at most `V` streams.

use libp2p::{quic, yamux};

/// The bytes `yamux` credits to every stream it accepts: 256 KiB, the initial
/// window of the `yamux` specification (`yamux::DEFAULT_CREDIT`), which the
/// vendored `yamux` also keeps as the most a stream window can reach
/// (`vendor/yamux/PIGEON-PATCH.md`, rule Y-W). QUIC gets the same figure for a
/// stream and for each stream of its connection window.
pub const STREAM_CREDIT_BYTES: u32 = 256 * 1024;

/// `Oc`: the request streams a client connection holds: the read that is held
/// over the calls that wait for it, and one other request, which may be a confirm
/// or a delivery that is held too, or the rest of one that timed out (ADR 0021
/// section 2.14, "The client connection"). It enters [`CLIENT_STREAM_LIMIT`]
/// through the test that pins the sum.
#[cfg(test)]
const CLIENT_REQUEST_STREAMS: usize = 2;

/// `Ic`: the streams a node opens to a client connection: none. The connection
/// gate of the node opens no stream on a client-class connection (ADR 0034
/// section 2.4: the outbound requests of `identify` are dropped there) and a
/// client runs no `identify`, so the node has no stream to open to a client. An
/// instance whose node opens streams to a client restates this value and
/// [`CLIENT_STREAM_LIMIT`]; a private instance does not, for it has no clients.
const CLIENT_NODE_STREAMS: usize = 0;

/// `Vc`: the most streams one client connection holds, `Oc + Ic + Nc` = 2 + 0 + 1
/// = 3 (ADR 0036 rule 5, "Stream limit of a client connection"). It is a literal,
/// not the sum: at 2, 0 and 1 a changed operator would still give a plausible
/// number, so a test pins the sum. The node opens no notify stream, so the streams
/// the peer may open stay `Ic`.
pub const CLIENT_STREAM_LIMIT: usize = 3;

/// Streams of one connection that are not request streams of the two protocols:
/// the request `identify` sends the peer, the push it sends, and the same two
/// that the peer sends to the node (the node opens no request stream, and `ping`
/// is not served).
const IDENTIFY_STREAMS: usize = 4;

/// Streams of one connection that carry a notify stream: one (ADR 0036 rule 5,
/// "Notify streams per connection"). It is a stream of the connection like any
/// other, so `yamux` and QUIC count it in `V` and in [`CLIENT_STREAM_LIMIT`].
const NOTIFY_STREAMS: usize = 1;

/// The most streams one connection may hold, `V`:
/// `--max-streams-per-connection` for each of the two request-response
/// protocols, the four streams of `identify` and the one notify stream. 13 at
/// the default of 4, 37 at 16, 203 at the largest cap of 99. `yamux` refuses
/// stream `V + 1`, and `V x` 256 KiB is the most receive window a connection
/// holds.
#[must_use]
pub const fn transport_stream_limit(max_streams_per_connection: usize) -> usize {
    max_streams_per_connection
        .saturating_mul(2)
        .saturating_add(IDENTIFY_STREAMS)
        .saturating_add(NOTIFY_STREAMS)
}

/// The `yamux` configuration of a node connection: `stream_limit` streams, and
/// with the vendored `yamux` a connection window of `stream_limit x` 256 KiB,
/// which `set_max_num_streams` sets itself (the window follows the count, so no
/// window is set here and the order of the two calls cannot panic).
#[must_use]
pub fn yamux_config(stream_limit: usize) -> yamux::Config {
    let mut config = yamux::Config::default();
    config.set_max_num_streams(stream_limit);
    config
}

/// The stream limit and the QUIC windows of one side of a connection: the one
/// value from which both [`TransportWindows::yamux`] and
/// [`TransportWindows::quic`] are built, so that TCP and QUIC carry the same
/// bound on a side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportWindows {
    /// The streams of both directions together (`yamux` counts them in one map,
    /// and the QUIC connection window is this many stream credits).
    streams: usize,
    /// The streams the peer may open (QUIC counts the two directions apart).
    inbound_streams: usize,
}

impl TransportWindows {
    /// The windows of a client connection: [`CLIENT_STREAM_LIMIT`] streams, of
    /// which the node opens none (the notify stream is the client's). Every
    /// transport of the client takes this value (ADR 0021 section 2.14, "The
    /// client connection").
    pub const CLIENT: Self = Self {
        streams: CLIENT_STREAM_LIMIT,
        inbound_streams: CLIENT_NODE_STREAMS,
    };

    /// The windows of a node connection under `--max-streams-per-connection`:
    /// [`transport_stream_limit`] streams, all of them the peer's (the node opens
    /// none on a request path).
    #[must_use]
    pub const fn node(max_streams_per_connection: usize) -> Self {
        let streams = transport_stream_limit(max_streams_per_connection);
        Self {
            streams,
            inbound_streams: streams,
        }
    }

    /// The streams of both directions together that a connection of this side
    /// holds: the limit that [`TransportWindows::yamux`] gives `yamux` and that
    /// the QUIC connection window counts in stream credits.
    #[must_use]
    pub const fn streams(self) -> usize {
        self.streams
    }

    /// The `yamux` configuration of this side.
    #[must_use]
    pub fn yamux(self) -> yamux::Config {
        yamux_config(self.streams)
    }

    /// `config` with the QUIC windows of this side: the streams the peer may
    /// open, the credit of `yamux` for each stream and for the connection one
    /// credit per stream of the side.
    #[must_use]
    pub fn quic(self, mut config: quic::Config) -> quic::Config {
        config.max_concurrent_stream_limit =
            u32::try_from(self.inbound_streams).unwrap_or(u32::MAX);
        config.max_stream_data = STREAM_CREDIT_BYTES;
        config.max_connection_data = u32::try_from(self.streams)
            .unwrap_or(u32::MAX)
            .saturating_mul(STREAM_CREDIT_BYTES);
        config
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::bulk::BulkLimits;
    use libp2p::identity::Keypair;

    #[test]
    fn the_stream_limit_follows_the_stream_cap() {
        // Two protocols at the cap, the four streams of `identify` and the one
        // notify stream.
        assert_eq!(transport_stream_limit(4), 13);
        assert_eq!(transport_stream_limit(16), 37);
        assert_eq!(transport_stream_limit(99), 203);
        assert_eq!(transport_stream_limit(1), 7);
        // Saturating, never wrapping: a value no validated cap reaches.
        assert_eq!(transport_stream_limit(usize::MAX), usize::MAX);
    }

    #[test]
    fn bulk_and_identify_fit_the_transport_limit_at_every_cap() {
        // A connection between two nodes carries `identify` and the bulk streams
        // of both directions, and no request stream. At the most places a cap
        // allows, one stream is left before `yamux` ends the connection.
        for cap in 1..=99 {
            let limits = BulkLimits::new(cap, 65_536, Duration::from_secs(30), cap).unwrap();
            assert_eq!(
                IDENTIFY_STREAMS + 2 * limits.per_connection() + 1,
                transport_stream_limit(cap),
                "cap {cap}"
            );
        }
    }

    #[test]
    fn the_yamux_configuration_builds_for_every_cap_in_the_order_that_cannot_panic() {
        // `set_max_num_streams` sets the connection window with the count, so
        // there is no second call to put in the wrong order; a panic here would be
        // the window below the credits of the streams (`vendor/yamux`, rule Y-W).
        for cap in 1..=99 {
            let _ = yamux_config(transport_stream_limit(cap));
        }
    }

    #[test]
    fn the_yamux_configuration_holds_the_stream_limit_and_its_window() {
        // Thirteen streams, the default cap of 4, and a connection window of
        // 13 x `STREAM_CREDIT_BYTES` (`vendor/yamux`, rule Y-W); the other two
        // fields are the library defaults. The window is built from the `yamux`
        // `DEFAULT_CREDIT`, which has no accessor, so this printed window is the
        // pin that `STREAM_CREDIT_BYTES` is the credit `yamux` gives a stream.
        let window = 13 * STREAM_CREDIT_BYTES;
        assert_eq!(
            format!("{:?}", yamux_config(13)),
            format!(
                "Config(Config {{ max_connection_receive_window: Some({window}), \
                 max_num_streams: 13, read_after_close: true, split_send_size: 16384 }})"
            )
        );
    }

    #[test]
    fn the_streams_of_a_side_are_its_stream_limit() {
        for cap in [1, 4, 99] {
            assert_eq!(
                TransportWindows::node(cap).streams(),
                transport_stream_limit(cap),
                "cap {cap}"
            );
        }
        assert_eq!(TransportWindows::CLIENT.streams(), CLIENT_STREAM_LIMIT);
    }

    #[test]
    fn the_node_quic_windows_follow_the_stream_limit() {
        let keypair = Keypair::ed25519_from_bytes([7; 32]).unwrap();
        for cap in [1, 16, 99] {
            let limit = transport_stream_limit(cap);
            let config = TransportWindows::node(cap).quic(quic::Config::new(&keypair));
            let limit = u32::try_from(limit).unwrap();
            assert_eq!(config.max_concurrent_stream_limit, limit, "cap {cap}");
            assert_eq!(config.max_stream_data, 256 * 1024, "cap {cap}");
            assert_eq!(
                config.max_connection_data,
                limit * 256 * 1024,
                "cap {cap}: the connection window is the stream limit times the credit"
            );
        }
        // At the largest cap the connection window is 203 x 256 KiB, 50.75 MiB,
        // against the 15 MB and 256 streams of the library default.
        let largest = TransportWindows::node(99).quic(quic::Config::new(&keypair));
        assert_eq!(largest.max_connection_data, 203 * 256 * 1024);
    }

    #[test]
    fn the_node_yamux_configuration_is_the_one_of_its_stream_limit() {
        for cap in [1, 4, 99] {
            assert_eq!(
                format!("{:?}", TransportWindows::node(cap).yamux()),
                format!("{:?}", yamux_config(transport_stream_limit(cap))),
                "cap {cap}"
            );
        }
    }

    #[test]
    fn the_client_stream_limit_is_its_requests_the_notify_stream_and_the_identify_streams_of_the_node()
     {
        // Two request streams (the held read and one other request), the
        // one notify stream, and no stream of the node: the gate opens none on a
        // client-class connection and a client runs no `identify`. The four
        // `identify` streams stay on the node side of `V`.
        assert_eq!(CLIENT_REQUEST_STREAMS, 2);
        assert_eq!(NOTIFY_STREAMS, 1);
        assert_eq!(CLIENT_NODE_STREAMS, 0);
        assert_eq!(IDENTIFY_STREAMS, 4);
        assert_eq!(
            CLIENT_STREAM_LIMIT,
            CLIENT_REQUEST_STREAMS + NOTIFY_STREAMS + CLIENT_NODE_STREAMS
        );
        assert_eq!(CLIENT_STREAM_LIMIT, 3);
    }

    #[test]
    fn the_client_yamux_configuration_holds_three_streams_and_768_kibibytes() {
        // Three streams and a connection window of 3 x 256 KiB = 768 KiB (rule
        // Y-W); the other two fields are the library defaults.
        assert_eq!(
            format!("{:?}", TransportWindows::CLIENT.yamux()),
            "Config(Config { max_connection_receive_window: Some(786432), \
             max_num_streams: 3, read_after_close: true, split_send_size: 16384 })"
        );
    }

    #[test]
    fn the_client_quic_configuration_holds_no_inbound_stream_and_768_kibibytes() {
        let keypair = Keypair::ed25519_from_bytes([7; 32]).unwrap();
        let config = TransportWindows::CLIENT.quic(quic::Config::new(&keypair));
        // No stream the node may open (QUIC counts the peer's streams only; the
        // notify stream is the client's), a stream window of 256 KiB, a connection
        // window of 3 x 256 KiB.
        assert_eq!(config.max_concurrent_stream_limit, 0);
        assert_eq!(config.max_stream_data, 262_144);
        assert_eq!(config.max_connection_data, 786_432);
    }
}
