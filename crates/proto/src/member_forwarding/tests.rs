// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the frames of member forwarding (ADR 0040 section 2.4), by
//! literal bytes.

use super::{
    HOP_FRAME_BYTES, HopCode, HopFrame, HopFrameError, HopKind, InnerProtocol, Opening, OpeningBy,
    OpeningError, PROTOCOL_NAME,
};

/// The `PeerId` of the key whose bytes are 1 to 32.
const PEER: [u8; 38] = [
    0x00, 0x24, 0x08, 0x01, 0x12, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
    18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
];

const PROOF: [u8; 9] = [0x01, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];

/// A frame of 40 bytes by its layout.
fn frame(kind: u8, inner: u8, peer: [u8; 38]) -> [u8; HOP_FRAME_BYTES] {
    let mut bytes = [0; 40];
    bytes[0] = kind;
    bytes[1] = inner;
    bytes[2..].copy_from_slice(&peer);
    bytes
}

#[test]
fn a_hop_frame_is_the_kind_the_protocol_and_the_peer_id_in_40_bytes() {
    assert_eq!(PROTOCOL_NAME, "/pigeon/member-forwarding/1");
    assert_eq!(HOP_FRAME_BYTES, 40);
    for (kind, byte) in [(HopKind::Request, 0x01), (HopKind::Delivery, 0x02)] {
        let hop = HopFrame {
            kind,
            inner: InnerProtocol::Blocks,
            peer: PEER,
        };
        assert_eq!(hop.encode(), frame(byte, 0x01, PEER), "{kind:?}");
        assert_eq!(HopFrame::decode(&frame(byte, 0x01, PEER)), Ok(hop));
    }
}

#[test]
fn every_kind_but_two_is_refused() {
    let refused: Vec<u8> = (0..=u8::MAX)
        .filter(|kind| HopFrame::decode(&frame(*kind, 0x01, PEER)) == Err(HopFrameError::Kind))
        .collect();
    let expected: Vec<u8> = (0..=u8::MAX)
        .filter(|kind| ![0x01, 0x02].contains(kind))
        .collect();
    assert_eq!(refused, expected);
}

#[test]
fn every_inner_protocol_but_the_block_protocol_is_refused() {
    let refused: Vec<u8> = (0..=u8::MAX)
        .filter(|inner| {
            let read = HopFrame::decode(&frame(0x01, *inner, PEER));
            read == Err(HopFrameError::InnerProtocol)
        })
        .collect();
    let expected: Vec<u8> = (0..=u8::MAX).filter(|inner| *inner != 0x01).collect();
    assert_eq!(refused, expected);
}

/// The only bytes that a frame has for a target are those of a `PeerId`. So an
/// address, whatever its form, is a malformed frame.
#[test]
fn bytes_that_are_not_the_one_encoding_of_a_peer_id_are_refused() {
    let with = |place: usize, byte: u8| {
        let mut peer = PEER;
        peer[place] = byte;
        peer
    };
    let mut address = [0; 38];
    // `/ip4/203.0.114.7/tcp/4001` in the binary form of an address.
    address[..8].copy_from_slice(&[0x04, 203, 0, 114, 7, 0x06, 0x0f, 0xa1]);
    for (name, peer) in [
        ("an address", address),
        ("another hash", with(0, 0x12)),
        ("another length", with(1, 0x23)),
        ("another field order", with(2, 0x12)),
        ("a key of another type", with(3, 0x02)),
        ("another key length", with(5, 0x1f)),
    ] {
        assert_eq!(
            HopFrame::decode(&frame(0x01, 0x01, peer)),
            Err(HopFrameError::PeerId),
            "{name}"
        );
    }
}

#[test]
fn the_form_of_a_frame_is_judged_before_its_protocol() {
    let mut bad_peer = PEER;
    bad_peer[0] = 0x12;
    assert_eq!(
        HopFrame::decode(&frame(0x03, 0x02, bad_peer)),
        Err(HopFrameError::Kind)
    );
    assert_eq!(
        HopFrame::decode(&frame(0x01, 0x02, bad_peer)),
        Err(HopFrameError::PeerId)
    );
}

#[test]
fn an_answer_has_seven_codes_and_no_other_byte_is_one() {
    let codes = [
        (0x00, HopCode::Ok),
        (0x01, HopCode::ForwardingOff),
        (0x02, HopCode::Malformed),
        (0x03, HopCode::ProtocolNotAllowed),
        (0x04, HopCode::Busy),
        (0x05, HopCode::NotAllowed),
        (0x06, HopCode::TargetUnavailable),
    ];
    for (byte, code) in codes {
        assert_eq!(code.as_byte(), byte, "{code:?}");
        assert_eq!(HopCode::from_byte(byte), Some(code), "{byte:#04x}");
    }
    for byte in 0x07..=u8::MAX {
        assert_eq!(HopCode::from_byte(byte), None, "{byte:#04x}");
    }
}

#[test]
fn a_frame_that_is_refused_has_one_code() {
    let answers = [
        HopFrameError::Kind,
        HopFrameError::PeerId,
        HopFrameError::InnerProtocol,
    ]
    .map(HopCode::from);
    assert_eq!(
        answers,
        [
            HopCode::Malformed,
            HopCode::Malformed,
            HopCode::ProtocolNotAllowed
        ]
    );
}

/// Each opening frame with its bytes, and whether its network has node proofs.
fn openings() -> [(Opening, bool, Vec<u8>); 4] {
    let requester = OpeningBy::Requester(InnerProtocol::Blocks);
    let public = |second| [&[0x01, second][..], &PROOF].concat();
    let opening = |by, proof| Opening { by, proof };
    [
        (opening(requester, Some(PROOF)), true, public(0x01)),
        (opening(OpeningBy::Target, Some(PROOF)), true, public(0x00)),
        (opening(requester, None), false, vec![0x01, 0x01]),
        (opening(OpeningBy::Target, None), false, vec![0x01, 0x00]),
    ]
}

#[test]
fn an_opening_frame_has_11_bytes_with_a_proof_and_2_without() {
    assert_eq!((Opening::len_on(true), Opening::len_on(false)), (11, 2));
    for (opening, has_proofs, bytes) in openings() {
        assert_eq!(opening.encode(), bytes, "{opening:?}");
        assert_eq!(
            Opening::decode(opening.by, has_proofs, &bytes),
            Ok(opening),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn only_version_1_opens_a_path_and_a_multistream_header_does_not() {
    for (opening, has_proofs, bytes) in openings() {
        for version in (0..=u8::MAX).filter(|version| *version != 0x01) {
            let mut bytes = bytes.clone();
            bytes[0] = version;
            assert_eq!(
                Opening::decode(opening.by, has_proofs, &bytes),
                Err(OpeningError::Version(version))
            );
        }
        let header = b"\x13/multistream/1.0.0\n";
        assert_eq!(
            Opening::decode(opening.by, has_proofs, &header[..bytes.len()]),
            Err(OpeningError::Version(0x13))
        );
    }
}

#[test]
fn the_second_byte_is_the_protocol_of_the_delivery_or_the_status_0() {
    for (opening, has_proofs, bytes) in openings() {
        for second in (0..=u8::MAX).filter(|second| *second != bytes[1]) {
            let mut bytes = bytes.clone();
            bytes[1] = second;
            assert_eq!(
                Opening::decode(opening.by, has_proofs, &bytes),
                Err(OpeningError::Second(second))
            );
        }
    }
}

#[test]
fn the_network_fixes_the_length_of_an_opening_frame_and_not_the_frame() {
    for (opening, has_proofs, bytes) in openings() {
        let read = Opening::decode(opening.by, !has_proofs, &bytes);
        assert_eq!(read, Err(OpeningError::Length(bytes.len())));
        let longer = [&bytes[..], &[0]].concat();
        let read = Opening::decode(opening.by, has_proofs, &longer);
        assert_eq!(read, Err(OpeningError::Length(longer.len())));
    }
}
