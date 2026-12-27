// SPDX-License-Identifier: AGPL-3.0-only
//! QUIC connection attempts as datagrams: one packet of a real dial, sent once
//! from a socket of its own, and the sign that a listener has read what was sent
//! to it. The form, type and fixed bits of a QUIC packet are never encrypted
//! (RFC 9000 section 17, RFC 9001 section 5.4.1).

use std::{net::SocketAddr, time::Duration};

use libp2p::{
    Multiaddr, PeerId, Transport as _,
    core::{
        Endpoint,
        transport::{DialOpts, PortUse},
    },
    quic,
};
use tokio::{net::UdpSocket, time};

/// The longest any exchange of the QUIC tests may take; a handshake ends well before it.
pub const WAIT_LIMIT: Duration = Duration::from_secs(30);
/// The largest UDP payload.
pub const DATAGRAM_LIMIT: usize = 65_535;
/// The smallest datagram a server answers (RFC 9000 section 14.1).
pub const SMALLEST_INITIAL: usize = 1_200;

pub type QuicTransport = quic::tokio::Transport;
pub type Handshake = Result<(PeerId, quic::Connection), quic::Error>;

/// Runs `future` and fails the test instead of hanging.
pub async fn within<T>(future: impl Future<Output = T>) -> T {
    time::timeout(WAIT_LIMIT, future)
        .await
        .expect("the exchange did not finish in time")
}

pub fn quic_address(address: SocketAddr) -> Multiaddr {
    format!("/ip4/{}/udp/{}/quic-v1", address.ip(), address.port())
        .parse()
        .unwrap()
}

pub async fn loopback_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

pub fn dial(
    transport: &mut QuicTransport,
    address: Multiaddr,
) -> impl Future<Output = Handshake> + Send + use<> {
    let options = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    transport.dial(address, options).unwrap()
}

/// What the unencrypted bits of the first packet of a datagram say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    VersionNegotiation,
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    Short,
}

#[derive(Debug, Clone, Copy)]
pub struct Datagram {
    pub kind: PacketKind,
    pub fixed_bit: bool,
    pub length: usize,
}

impl Datagram {
    pub fn read(bytes: &[u8]) -> Self {
        let kind = match (bytes[0] & 0x80, bytes.get(1..5), bytes[0] & 0x30) {
            (0, _, _) => PacketKind::Short,
            (_, Some([0, 0, 0, 0]), _) => PacketKind::VersionNegotiation,
            (_, _, 0x00) => PacketKind::Initial,
            (_, _, 0x10) => PacketKind::ZeroRtt,
            (_, _, 0x20) => PacketKind::Handshake,
            (_, _, _) => PacketKind::Retry,
        };
        Self {
            kind,
            fixed_bit: bytes[0] & 0x40 != 0,
            length: bytes.len(),
        }
    }
}

/// The first datagram of a real dial of `dialer` that nothing answers: an Initial with a
/// connection id and a client hello of its own.
pub async fn first_datagram_of_a_dial(dialer: &mut QuicTransport) -> Vec<u8> {
    let silent = loopback_socket().await;
    let address = quic_address(silent.local_addr().unwrap());
    let dialled = tokio::spawn(dial(dialer, address));
    let mut bytes = vec![0_u8; DATAGRAM_LIMIT];
    let (length, _) = within(silent.recv_from(&mut bytes)).await.unwrap();
    dialled.abort();
    bytes.truncate(length);
    assert_eq!(Datagram::read(&bytes).kind, PacketKind::Initial);
    bytes
}

/// Returns when the listener has read every datagram that was sent to it before the call. The
/// probe has a version that no endpoint speaks; the endpoint answers it from its receive loop,
/// in order, and whether or not anything polls the listener.
pub async fn until_the_listener_read_everything(listener: SocketAddr) {
    let mut probe = vec![0_u8; SMALLEST_INITIAL];
    // Long header, version 0x0a1a2a3a, then two connection ids of eight zero bytes.
    probe[..6].copy_from_slice(&[0xc0, 0x0a, 0x1a, 0x2a, 0x3a, 8]);
    probe[14] = 8;
    let socket = loopback_socket().await;
    socket.send_to(&probe, listener).await.unwrap();
    let mut answer = [0_u8; SMALLEST_INITIAL];
    let length = within(socket.recv(&mut answer)).await.unwrap();
    assert_eq!(
        Datagram::read(&answer[..length]).kind,
        PacketKind::VersionNegotiation
    );
}
