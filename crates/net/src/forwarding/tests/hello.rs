// SPDX-License-Identifier: AGPL-3.0-only
//! The first messages of TLS 1.3 by their bytes (RFC 8446 section 4), for an end
//! that offers another key exchange than a node does. No test needs the secrets
//! of such an end: the handshake has to stop at its first message.

/// X25519 alone, as RFC 8446 names it.
pub(super) const CLASSICAL: u16 = 0x001d;
/// X25519MLKEM768.
pub(super) const HYBRID: u16 = 0x11ec;

/// Bytes behind their length in two bytes.
fn long(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("a short message");
    [&len.to_be_bytes()[..], bytes].concat()
}

/// Bytes behind their length in one byte.
fn short(bytes: &[u8]) -> Vec<u8> {
    let len = u8::try_from(bytes.len()).expect("a short field");
    [&[len][..], bytes].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &long(body)].concat()
}

/// The two versions, a random and a session id, as both hellos start.
fn start(session: &[u8]) -> Vec<u8> {
    [&[0x03, 0x03][..], &[0x5a; 32], &short(session)].concat()
}

/// One handshake message in one record.
fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let message = [&[kind, 0x00][..], &long(body)].concat();
    [&[0x16, 0x03, 0x01][..], &long(&message)].concat()
}

/// A client that offers only `group`. A share of the hybrid group is long, so a
/// client may send none and wait to be asked for it.
pub(super) fn client_hello(group: u16) -> Vec<u8> {
    let group_bytes = group.to_be_bytes();
    let share = if group == CLASSICAL {
        [&group_bytes[..], &long(&[0x09; 32])].concat()
    } else {
        Vec::new()
    };
    let extensions = [
        // TLS 1.3 and no other version.
        extension(0x002b, &short(&[0x03, 0x04])),
        extension(0x000a, &long(&group_bytes)),
        extension(0x0033, &long(&share)),
        // Ed25519 and ECDSA with P-256.
        extension(0x000d, &long(&[0x08, 0x07, 0x04, 0x03])),
        extension(0x0010, &long(&short(b"libp2p"))),
    ];
    let body = [
        start(&[0x33; 32]),
        // The cipher suites of the vendored TLS, then no compression.
        long(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]),
        short(&[0x00]),
        long(&extensions.concat()),
    ];
    record(0x01, &body.concat())
}

/// A server that answers the client hello in `hello` with a share of X25519.
pub(super) fn classical_server_hello(hello: &[u8]) -> Vec<u8> {
    // Behind the headers of record and message, the version and the random.
    let session = &hello[44..44 + usize::from(hello[43])];
    let extensions = [
        extension(0x002b, &[0x03, 0x04]),
        extension(
            0x0033,
            &[&CLASSICAL.to_be_bytes()[..], &long(&[0x09; 32])].concat(),
        ),
    ];
    let body = [
        start(session),
        vec![0x13, 0x01, 0x00],
        long(&extensions.concat()),
    ];
    record(0x02, &body.concat())
}

/// Whether `hello` offers `group` in the extension of the supported groups, and
/// no other one.
pub(super) fn offers_only(hello: &[u8], group: u16) -> bool {
    let extension = extension(0x000a, &long(&group.to_be_bytes()));
    hello
        .windows(extension.len())
        .any(|window| window == extension)
}
