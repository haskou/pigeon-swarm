// SPDX-License-Identifier: AGPL-3.0-only
//! The oracle of the hand-parsed invitation entry: `pigeon-proto` reads the
//! four entry shapes as fixed byte layouts and has no multiaddr library, so
//! this test holds it to the library that writes and reads the same bytes in
//! the node. For each shape, key, port and address family, the bytes of
//! `Multiaddr::to_vec` are accepted by the invitation reader unchanged, and
//! every entry the reader accepts decodes in libp2p to the expected protocols
//! and re-encodes to the same bytes. A byte form the library never writes (a
//! varint with a redundant continuation byte) is refused by the reader.

use libp2p::{
    Multiaddr, PeerId,
    identity::{PublicKey, ed25519},
    multiaddr::Protocol,
};
use pigeon_proto::{crockford, invitation::Invitation};

/// RFC 8032 section 7.1 test 1 and test 2 public keys.
const KEYS: [[u8; 32]; 2] = [
    [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ],
    [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ],
];

const PORTS: [u16; 2] = [1, 65_535];
const ADDRESSES: [&str; 2] = ["ip4/1.2.3.4", "ip6/2a00:1450::1"];
const NOW_MS: u64 = 1_800_000_000_000;

fn peer_of(key: &[u8; 32]) -> PeerId {
    let Ok(public) = ed25519::PublicKey::try_from_bytes(key) else {
        panic!("not a valid Ed25519 point");
    };
    PeerId::from_public_key(&PublicKey::from(public))
}

/// The libp2p multiaddr of one shape: `transport` is `tcp` or `udp`, and a
/// `udp` entry ends in `quic-v1` before the peer.
fn multiaddr(address: &str, transport: &str, port: u16, key: &[u8; 32]) -> Multiaddr {
    let quic = if transport == "udp" { "/quic-v1" } else { "" };
    let text = format!("/{address}/{transport}/{port}{quic}/p2p/{}", peer_of(key));
    match text.parse() {
        Ok(parsed) => parsed,
        Err(error) => panic!("{text} is not a multiaddr: {error}"),
    }
}

/// Every shape the invitation accepts: both families, both transports, both
/// keys, the lowest and the highest port.
fn shapes() -> Vec<(Multiaddr, u16, [u8; 32])> {
    let mut all = Vec::new();
    for address in ADDRESSES {
        for transport in ["tcp", "udp"] {
            for port in PORTS {
                for key in KEYS {
                    all.push((multiaddr(address, transport, port, &key), port, key));
                }
            }
        }
    }
    all
}

/// The text of an invitation with one entry and no token.
fn invitation_text(entry: &[u8]) -> String {
    let mut payload = vec![0x01];
    payload.extend_from_slice(&(NOW_MS + 1_000).to_be_bytes());
    payload.push(0x00);
    payload.push(1);
    payload.push(u8::try_from(entry.len()).unwrap_or(u8::MAX));
    payload.extend_from_slice(entry);
    format!("PIGEON://INVITE/{}", crockford::encode(&payload).as_str())
}

fn parse(entry: &[u8]) -> Option<Invitation> {
    Invitation::parse(invitation_text(entry).as_bytes(), NOW_MS).ok()
}

#[test]
fn the_reader_accepts_the_bytes_libp2p_writes_for_every_shape() {
    let all = shapes();
    assert_eq!(
        all.len(),
        16,
        "2 families x 2 transports x 2 ports x 2 keys"
    );
    for (address, _, _) in all {
        let bytes = address.to_vec();
        let invitation = parse(&bytes).unwrap_or_else(|| panic!("{address} is refused"));
        assert_eq!(invitation.entries().len(), 1, "{address}");
        assert_eq!(
            invitation.entries()[0].as_ref(),
            bytes.as_slice(),
            "{address}"
        );
    }
}

#[test]
fn every_accepted_entry_is_the_address_libp2p_decodes_and_writes_back() {
    for (address, port, key) in shapes() {
        let invitation = parse(&address.to_vec()).expect("accepted above");
        let accepted = invitation.entries()[0].as_ref().to_vec();
        let decoded = Multiaddr::try_from(accepted.clone())
            .unwrap_or_else(|error| panic!("libp2p refuses {address}: {error}"));
        assert_eq!(decoded.to_vec(), accepted, "{address}");
        assert_eq!(decoded, address);

        let protocols: Vec<Protocol<'_>> = decoded.iter().collect();
        let (transport, rest) = protocols.split_at(2);
        assert!(matches!(transport[0], Protocol::Ip4(_) | Protocol::Ip6(_)));
        match (&transport[1], rest) {
            (Protocol::Tcp(tcp), [Protocol::P2p(peer)]) => {
                assert_eq!((*tcp, *peer), (port, peer_of(&key)), "{address}");
            }
            (Protocol::Udp(udp), [Protocol::QuicV1, Protocol::P2p(peer)]) => {
                assert_eq!((*udp, *peer), (port, peer_of(&key)), "{address}");
            }
            other => panic!("{address} decodes to {other:?}"),
        }
    }
}

/// `bytes` with the first occurrence of `code` replaced by `longer`.
fn replaced(bytes: &[u8], code: &[u8], longer: &[u8]) -> Vec<u8> {
    let Some(at) = bytes.windows(code.len()).position(|window| window == code) else {
        panic!("the code is not in the entry");
    };
    let mut edited = bytes[..at].to_vec();
    edited.extend_from_slice(longer);
    edited.extend_from_slice(&bytes[at + code.len()..]);
    edited
}

#[test]
fn a_varint_with_a_redundant_byte_is_refused_though_the_bytes_name_the_same_address() {
    let tcp = multiaddr(ADDRESSES[0], "tcp", 4001, &KEYS[0]).to_vec();
    let quic = multiaddr(ADDRESSES[0], "udp", 4001, &KEYS[0]).to_vec();
    // `tcp` (6) as 0x86 0x00; `udp` (273 = 0x91 0x02) as 0x91 0x82 0x00;
    // `quic-v1` (461 = 0xcd 0x03) as 0xcd 0x83 0x00.
    let cases = [
        (
            "tcp",
            replaced(&tcp, &[0x06, 0x0f, 0xa1], &[0x86, 0x00, 0x0f, 0xa1]),
        ),
        ("udp", replaced(&quic, &[0x91, 0x02], &[0x91, 0x82, 0x00])),
        (
            "quic-v1",
            replaced(&quic, &[0xcd, 0x03], &[0xcd, 0x83, 0x00]),
        ),
    ];
    for (name, bytes) in cases {
        assert!(parse(&bytes).is_none(), "{name}: the reader accepts it");
        // The library may read such bytes, but it never writes them: the one
        // form it writes is the minimal one, which the reader accepts.
        if let Ok(decoded) = Multiaddr::try_from(bytes.clone()) {
            assert_ne!(decoded.to_vec(), bytes, "{name}: libp2p writes it back");
            assert!(
                parse(&decoded.to_vec()).is_some(),
                "{name}: the minimal form"
            );
        }
    }
}
