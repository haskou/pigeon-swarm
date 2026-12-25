// SPDX-License-Identifier: AGPL-3.0-only
//! The one transport of a private network: TCP, `pnet`, TLS 1.3 and Yamux
//! (ADR 0003 section 3.1).
//!
//! This is the only module that names the key type of `libp2p-pnet`, whose
//! `Display` prints the key: the value goes straight into the transport and to
//! no other place. The copy in the transport lives as long as the swarm and
//! nothing wipes it (ADR 0031, residual R4).

use libp2p::{
    PeerId, Transport as _,
    core::{muxing::StreamMuxerBox, transport::Boxed, upgrade::Version},
    pnet::{PnetConfig, PreSharedKey},
    tcp, tls,
};
use pigeon_crypto::node_keys::NetworkKey;
use pigeon_net::transport::TransportWindows;

/// TCP with every byte under `key`, then TLS with the identity of `tls`, then
/// Yamux with `windows`. `key` is taken by value: no path builds this transport
/// without `pnet`.
///
/// The caller bounds the setup of a connection, the wait for the first bytes of
/// `pnet` included, with the connection timeout of the swarm.
pub(super) fn private_transport(
    key: NetworkKey,
    tls: tls::Config,
    windows: TransportWindows,
) -> Boxed<(PeerId, StreamMuxerBox)> {
    let pnet = key.with_pnet_key_bytes(|bytes| PnetConfig::new(PreSharedKey::new(*bytes)));
    tcp::tokio::Transport::new(tcp::Config::default())
        .and_then(move |socket, _| pnet.handshake(socket))
        // Not `V1Lazy`: a dialer with another key would send the first message of
        // TLS before the listener agreed to it.
        .upgrade(Version::V1)
        .authenticate(tls)
        .multiplex(windows.yamux())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}
