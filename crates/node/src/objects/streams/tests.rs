// SPDX-License-Identifier: AGPL-3.0-only
//! The sources of the connections, and the summary line of a server.

use libp2p::Multiaddr;

use super::*;
use crate::{
    logging::{subscriber, test_support::Capture},
    objects::test_support::server_with_a_refusal,
    peer_cache::test_builders::{dialer, listener, tcp_address},
};

fn streams() -> ObjectStreams {
    ObjectStreams::none(PrefixLengths::new(32, 56).unwrap())
}

#[test]
fn both_ends_of_a_connection_give_a_source_until_it_closes() {
    let mut streams = streams();
    let address = tcp_address([203, 0, 114, 7]);
    let source = streams.prefixes.keys_of_multiaddr(&address);
    assert!(source.is_some());
    let ends = [dialer(address.clone()), listener(address)];
    for (id, endpoint) in ends.iter().enumerate() {
        let connection = ConnectionId::new_unchecked(id);
        streams.connected(connection, endpoint);
        assert_eq!(streams.sources.get(&connection).copied(), source);
    }

    streams.closed(ConnectionId::new_unchecked(0));
    assert_eq!(streams.sources.len(), 1);
    streams.closed(ConnectionId::new_unchecked(1));
    assert!(streams.sources.is_empty());
}

#[test]
fn an_address_without_an_ip_gives_no_source() {
    let mut streams = streams();
    let name: Multiaddr = "/dns4/example.invalid/tcp/1".parse().unwrap();
    streams.connected(ConnectionId::new_unchecked(1), &listener(name));
    assert!(streams.sources.is_empty());
}

#[tokio::test]
async fn the_refusals_of_the_server_are_written_once() {
    let mut streams = streams();
    streams.serve_from(server_with_a_refusal().await);
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        streams.flush_summary();
        streams.flush_summary();
    });
    let text = capture.text();
    assert_eq!(text.matches("over_limit=1").count(), 1, "{text}");
    assert_eq!(text.lines().count(), 1, "{text}");
}
