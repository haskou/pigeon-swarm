// SPDX-License-Identifier: AGPL-3.0-only
//! The `yamux` stream limit of a node connection (ADR 0021 section 2.14,
//! "transport windows"): the one builder of the `yamux` configuration that the
//! node runs and that the fuzz harness of the vendored `yamux` drives.
//!
//! `yamux` credits 256 KiB (`DEFAULT_CREDIT`) to every inbound stream it
//! accepts before `libp2p` has negotiated a protocol on it, so the memory a
//! connection can make the node hold in receive windows is its stream count
//! times that credit. The stream count is [`transport_stream_limit`] (`V`), a
//! function of `--max-streams-per-connection`. `yamux` refuses stream `V + 1`
//! with a go-away: an honest peer then closes the connection, and one that
//! ignores the go-away keeps at most `V` streams.

use libp2p::yamux;

/// Streams of one connection that are not request streams of the two protocols:
/// the request `identify` sends the peer, the push it sends, and the same two
/// that the peer sends to the node (the node opens no request stream, and `ping`
/// is not served).
const IDENTIFY_STREAMS: usize = 4;

/// The most streams one connection may hold, `V`:
/// `--max-streams-per-connection` for each of the two request-response
/// protocols and the four streams of `identify`. 12 at the default of 4, 36 at
/// 16, 202 at the largest cap of 99. `yamux` refuses stream `V + 1`, and
/// `V x` 256 KiB is the most receive window a connection holds.
#[must_use]
pub const fn transport_stream_limit(max_streams_per_connection: usize) -> usize {
    max_streams_per_connection
        .saturating_mul(2)
        .saturating_add(IDENTIFY_STREAMS)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stream_limit_follows_the_stream_cap() {
        // Two protocols at the cap, and the four streams of `identify`.
        assert_eq!(transport_stream_limit(16), 36);
        assert_eq!(transport_stream_limit(99), 202);
        assert_eq!(transport_stream_limit(1), 6);
        // Saturating, never wrapping: a value no validated cap reaches.
        assert_eq!(transport_stream_limit(usize::MAX), usize::MAX);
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
        // Twelve streams, the default cap of 4, and a connection window of
        // 12 x 256 KiB (`vendor/yamux`, rule Y-W); the other two fields are the
        // library defaults.
        assert_eq!(
            format!("{:?}", yamux_config(12)),
            "Config(Config { max_connection_receive_window: Some(3145728), \
             max_num_streams: 12, read_after_close: true, split_send_size: 16384 })"
        );
    }
}
