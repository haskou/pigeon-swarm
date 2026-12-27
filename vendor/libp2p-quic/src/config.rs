// Copyright 2017-2020 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use std::{fmt, sync::Arc, time::Duration};

// pigeon: Q-P, the peer that a dial expects.
use libp2p_identity::PeerId;
use quinn::{
    MtuDiscoveryConfig, VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    // pigeon: Q-P, the certificate that every dial presents, kept apart from the key.
    rustls::client::ResolvesClientCert,
};

// pigeon: Q-P, the failure to build the configuration of one dial.
use crate::Error;

// pigeon: Q-R, see the field `listener_socket`.
type SocketLayer =
    Arc<dyn Fn(Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket> + Send + Sync>;

// pigeon: Q-R, the field in the transport, which has a `Debug` text.
/// The setting [`Config::listener_socket`].
pub(crate) struct ListenerSocket(Option<SocketLayer>);

impl ListenerSocket {
    pub(crate) fn layer(
        &self,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
    ) -> Arc<dyn quinn::AsyncUdpSocket> {
        match &self.0 {
            Some(layer) => layer(socket),
            None => socket,
        }
    }
}

impl From<Option<SocketLayer>> for ListenerSocket {
    fn from(layer: Option<SocketLayer>) -> Self {
        Self(layer)
    }
}

impl fmt::Debug for ListenerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerSocket").finish_non_exhaustive()
    }
}

// pigeon: Q-C, the two controllers that a caller can choose between.
/// The congestion controller of every connection of the transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CongestionController {
    /// Cubic, the default of [`quinn`].
    #[default]
    Cubic,
    /// BBR, which keeps its rate on a link that loses packets.
    Bbr,
}

/// Config for the transport.
#[derive(Clone)]
pub struct Config {
    /// Timeout for the initial handshake when establishing a connection.
    /// The actual timeout is the minimum of this and the [`Config::max_idle_timeout`].
    pub handshake_timeout: Duration,
    /// Maximum duration of inactivity in ms to accept before timing out the connection.
    pub max_idle_timeout: u32,
    /// Period of inactivity before sending a keep-alive packet.
    /// Must be set lower than the idle_timeout of both
    /// peers to be effective.
    ///
    /// See [`quinn::TransportConfig::keep_alive_interval`] for more
    /// info.
    pub keep_alive_interval: Duration,
    /// Maximum number of incoming bidirectional streams that may be open
    /// concurrently by the remote peer.
    pub max_concurrent_stream_limit: u32,

    /// Max unacknowledged data in bytes that may be sent on a single stream.
    pub max_stream_data: u32,

    /// Max unacknowledged data in bytes that may be sent in total on all streams
    /// of a connection.
    pub max_connection_data: u32,

    /// Support QUIC version draft-29 for dialing and listening.
    ///
    /// Per default only QUIC Version 1 / [`libp2p_core::multiaddr::Protocol::QuicV1`]
    /// is supported.
    ///
    /// If support for draft-29 is enabled servers support draft-29 and version 1 on all
    /// QUIC listening addresses.
    /// As client the version is chosen based on the remote's address.
    #[deprecated(note = "QUIC draft versions are no longer supported")]
    pub support_draft_29: bool,

    // pigeon: Q-C, the controller is a setting; Cubic, as released, unless it is set.
    /// Congestion controller of every connection, dialled or accepted.
    pub congestion_controller: CongestionController,
    // pigeon: Q-R, address validation is a setting; off, as released, unless it is set.
    /// Answers an Initial from an address that is not validated with a Retry packet, before any
    /// handshake work. A client pays one more round trip; a spoofed source never gets further.
    pub retry_unvalidated_sources: bool,
    // pigeon: Q-I, the cap of quinn is a setting; `None` keeps the default of quinn.
    /// Most connection attempts of one listener that wait to be accepted, see
    /// [`quinn::ServerConfig::max_incoming`]. An Initial above it is dropped with no answer.
    pub max_incoming: Option<usize>,
    // pigeon: Q-R, a test puts a socket that refuses under the one that keeps Retry packets.
    #[doc(hidden)]
    pub listener_socket: Option<SocketLayer>,

    /// TLS client config for the inner [`quinn::ClientConfig`].
    client_tls_config: Arc<QuicClientConfig>,
    // pigeon: Q-P, a dial that names its peer presents the same certificate as every other dial.
    /// The certificate of [`Config::client_tls_config`] and its key, which is not the identity key.
    client_certificate: Arc<dyn ResolvesClientCert>,
    /// TLS server config for the inner [`quinn::ServerConfig`].
    server_tls_config: Arc<QuicServerConfig>,
    /// Libp2p identity of the node.
    keypair: libp2p_identity::Keypair,

    /// Parameters governing MTU discovery. See [`MtuDiscoveryConfig`] for details.
    mtu_discovery_config: Option<MtuDiscoveryConfig>,
}

#[expect(deprecated)]
impl Config {
    /// Creates a new configuration object with default values.
    pub fn new(keypair: &libp2p_identity::Keypair) -> Self {
        // pigeon: Q-P, the certificate is kept before `quinn` takes the TLS config.
        let client_tls_config = libp2p_tls::make_client_config(keypair, None).unwrap();
        let client_certificate = Arc::clone(&client_tls_config.client_auth_cert_resolver);
        let client_tls_config = Arc::new(QuicClientConfig::try_from(client_tls_config).unwrap());
        let server_tls_config = Arc::new(
            QuicServerConfig::try_from(libp2p_tls::make_server_config(keypair).unwrap()).unwrap(),
        );
        Self {
            client_tls_config,
            // pigeon: Q-P, see the field.
            client_certificate,
            server_tls_config,
            support_draft_29: false,
            // pigeon: Q-C, Q-R, Q-I, the settings start at the behaviour as released.
            congestion_controller: CongestionController::Cubic,
            retry_unvalidated_sources: false,
            max_incoming: None,
            listener_socket: None,
            handshake_timeout: Duration::from_secs(5),
            max_idle_timeout: 10 * 1000,
            max_concurrent_stream_limit: 256,
            keep_alive_interval: Duration::from_secs(5),
            max_connection_data: 15_000_000,

            // Ensure that one stream is not consuming the whole connection.
            max_stream_data: 10_000_000,
            keypair: keypair.clone(),
            mtu_discovery_config: Some(Default::default()),
        }
    }

    /// Set the upper bound to the max UDP payload size that MTU discovery will search for.
    pub fn mtu_upper_bound(mut self, value: u16) -> Self {
        self.mtu_discovery_config
            .get_or_insert_with(Default::default)
            .upper_bound(value);
        self
    }

    /// Disable MTU path discovery (it is enabled by default).
    pub fn disable_path_mtu_discovery(mut self) -> Self {
        self.mtu_discovery_config = None;
        self
    }
}

/// Represents the inner configuration for [`quinn`].
#[derive(Debug, Clone)]
pub(crate) struct QuinnConfig {
    pub(crate) client_config: quinn::ClientConfig,
    pub(crate) server_config: quinn::ServerConfig,
    pub(crate) endpoint_config: quinn::EndpointConfig,
    // pigeon: Q-P, what the config of a dial that names its peer is built from.
    client_certificate: Arc<dyn ResolvesClientCert>,
    transport: Arc<quinn::TransportConfig>,
}

// pigeon: Q-P, the seed of a key that signs for nobody: `make_client_config` wants an identity to
// make a certificate with, and that certificate is replaced before the config is used. The
// identity key itself is not kept in the transport for this.
const STAND_IN_SEED: [u8; 32] = [0; 32];

// pigeon: Q-P, one TLS config per dial, because the expected peer is a part of it.
impl QuinnConfig {
    /// The config of one dial. With `expected_peer` the handshake fails unless that peer answers,
    /// before this side has shown its certificate; without it, whoever answers is accepted.
    pub(crate) fn client_config_for(
        &self,
        expected_peer: Option<PeerId>,
    ) -> Result<quinn::ClientConfig, Error> {
        let Some(expected_peer) = expected_peer else {
            return Ok(self.client_config.clone());
        };
        let mut stand_in_seed = STAND_IN_SEED;
        let stand_in = libp2p_identity::Keypair::ed25519_from_bytes(&mut stand_in_seed)
            .map_err(std::io::Error::other)?;
        let mut tls_config = libp2p_tls::make_client_config(&stand_in, Some(expected_peer))
            .map_err(std::io::Error::other)?;
        tls_config.client_auth_cert_resolver = Arc::clone(&self.client_certificate);
        let tls_config = QuicClientConfig::try_from(tls_config).map_err(std::io::Error::other)?;

        // A new config has an address-validation token store of its own. The store is keyed by the
        // server name, which is the same for every peer, so a shared one would send the token that
        // one peer issued to another.
        let mut client_config = quinn::ClientConfig::new(Arc::new(tls_config));
        client_config.transport_config(Arc::clone(&self.transport));
        Ok(client_config)
    }
}

#[expect(deprecated)]
impl From<Config> for QuinnConfig {
    fn from(config: Config) -> QuinnConfig {
        let Config {
            client_tls_config,
            // pigeon: Q-P, goes to the config of each dial that names its peer.
            client_certificate,
            server_tls_config,
            max_idle_timeout,
            max_concurrent_stream_limit,
            keep_alive_interval,
            max_connection_data,
            max_stream_data,
            support_draft_29,
            // pigeon: Q-C, Q-I, two settings of `quinn`; Q-R belongs to the listener, which reads
            // it as it does the handshake timeout.
            congestion_controller,
            max_incoming,
            retry_unvalidated_sources: _,
            listener_socket: _,
            handshake_timeout: _,
            keypair,
            mtu_discovery_config,
        } = config;
        let mut transport = quinn::TransportConfig::default();
        // Disable uni-directional streams.
        transport.max_concurrent_uni_streams(0u32.into());
        transport.max_concurrent_bidi_streams(max_concurrent_stream_limit.into());
        // Disable datagrams.
        transport.datagram_receive_buffer_size(None);
        transport.keep_alive_interval(Some(keep_alive_interval));
        transport.max_idle_timeout(Some(VarInt::from_u32(max_idle_timeout).into()));
        transport.allow_spin(false);
        transport.stream_receive_window(max_stream_data.into());
        transport.receive_window(max_connection_data.into());
        transport.mtu_discovery_config(mtu_discovery_config);
        // pigeon: Q-C, dialled and accepted connections share this config; Cubic is its default.
        if congestion_controller == CongestionController::Bbr {
            let bbr = quinn::congestion::BbrConfig::default();
            transport.congestion_controller_factory(Arc::new(bbr));
        }
        let transport = Arc::new(transport);

        let mut server_config = quinn::ServerConfig::with_crypto(server_tls_config);
        server_config.transport = Arc::clone(&transport);
        // Disables connection migration.
        // Long-term this should be enabled, however we then need to handle address change
        // on connections in the `Connection`.
        server_config.migration(false);
        // pigeon: Q-I, set only on request, so the default stays the one of `quinn`.
        if let Some(max_incoming) = max_incoming {
            server_config.max_incoming(max_incoming);
        }

        let mut client_config = quinn::ClientConfig::new(client_tls_config);
        // pigeon: Q-P, shared, because the config of each dial that names its peer needs it too.
        client_config.transport_config(Arc::clone(&transport));

        let mut endpoint_config = keypair
            .derive_secret(b"libp2p quic stateless reset key")
            .map(|secret| {
                let reset_key = Arc::new(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret));
                quinn::EndpointConfig::new(reset_key)
            })
            .unwrap_or_default();

        if !support_draft_29 {
            endpoint_config.supported_versions(vec![1]);
        }

        QuinnConfig {
            client_config,
            server_config,
            endpoint_config,
            // pigeon: Q-P, see the fields.
            client_certificate,
            transport,
        }
    }
}
