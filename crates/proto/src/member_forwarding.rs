// SPDX-License-Identifier: AGPL-3.0-only
//! The frames of member forwarding, `/pigeon/member-forwarding/1` (ADR 0040
//! section 2.4). No stream and no clock: `pigeon-net` (`forwarding`) has both.
//!
//! | frame | bytes | layout |
//! |---|---|---|
//! | hop | 40 | kind (1), inner protocol (1), `PeerId` (38) |
//! | answer to a hop | 1 | [`HopCode`] |
//! | opening, public network | 11 | version (1), second byte (1), node proof (9) |
//! | opening, private network | 2 | version (1), second byte (1) |
//!
//! Every length is fixed, so no reader takes one from its peer, and there is no
//! field for an address. The opening frames run inside the inner channel; the
//! kind of the network fixes their length, never the frame.

use crate::invitation::{PEER_ID_BYTES, ed25519_key_of_peer_id};

/// The protocol id. Any other layout or meaning takes a new one (ADR 0012
/// section 10.2 row V24).
pub const PROTOCOL_NAME: &str = "/pigeon/member-forwarding/1";

/// Length of a `PeerId` of an Ed25519 key.
pub const HOP_PEER_BYTES: usize = PEER_ID_BYTES;

/// Length of the frame that opens a hop, of both kinds.
pub const HOP_FRAME_BYTES: usize = 2 + HOP_PEER_BYTES;

/// Length of the node proof in an opening frame.
pub const PATH_PROOF_BYTES: usize = 9;

/// Length of an opening frame without a proof.
pub const PRIVATE_OPENING_BYTES: usize = 2;

/// The one version of a path. An ordinary connection starts with `0x13`.
const OPENING_VERSION: u8 = 0x01;

/// The status of a target that takes the path.
const STATUS_OK: u8 = 0x00;

/// Length of an opening frame with a proof.
pub const PUBLIC_OPENING_BYTES: usize = PRIVATE_OPENING_BYTES + PATH_PROOF_BYTES;

/// Why the 40 bytes of a hop were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HopFrameError {
    /// The first byte is no kind.
    #[error("the kind of the frame is not known")]
    Kind,
    /// The bytes are not the one encoding of a `PeerId` of an Ed25519 key.
    #[error("the PeerId of the frame is not canonical")]
    PeerId,
    /// The inner protocol is not in the closed list.
    #[error("the inner protocol of the frame is not forwarded")]
    InnerProtocol,
}

/// Which hop a frame opens, by its first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopKind {
    /// `0x01`: to the forwarder; the frame names the target.
    Request,
    /// `0x02`: to the target; the frame names the requester.
    Delivery,
}

impl HopKind {
    /// The first byte of the frame.
    const fn as_byte(self) -> u8 {
        match self {
            Self::Request => 0x01,
            Self::Delivery => 0x02,
        }
    }

    /// The kind that `byte` is.
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Request),
            0x02 => Some(Self::Delivery),
            _ => None,
        }
    }
}

/// The closed list of what a path carries (ADR 0040 section 2.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InnerProtocol {
    /// The block protocol.
    Blocks = 0x01,
}

impl InnerProtocol {
    /// The protocol of `byte`, when it is in the closed list.
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Blocks),
            _ => None,
        }
    }
}

/// The frame that opens a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HopFrame {
    /// Which hop it opens.
    pub kind: HopKind,
    /// What the path carries.
    pub inner: InnerProtocol,
    /// The bytes of the `PeerId`: the target in a request, the requester in a
    /// delivery.
    pub peer: [u8; HOP_PEER_BYTES],
}

impl HopFrame {
    /// The frame as it is sent.
    #[must_use]
    pub fn encode(&self) -> [u8; HOP_FRAME_BYTES] {
        let mut bytes = [0; HOP_FRAME_BYTES];
        bytes[0] = self.kind.as_byte();
        bytes[1] = self.inner as u8;
        bytes[2..].copy_from_slice(&self.peer);
        bytes
    }

    /// Reads a frame: the form first, which is the kind and the `PeerId`, then
    /// the inner protocol.
    ///
    /// # Errors
    /// [`HopFrameError`], the first failing check.
    pub fn decode(bytes: &[u8; HOP_FRAME_BYTES]) -> Result<Self, HopFrameError> {
        let [kind, inner, peer @ ..] = *bytes;
        let kind = HopKind::from_byte(kind).ok_or(HopFrameError::Kind)?;
        ed25519_key_of_peer_id(&peer).ok_or(HopFrameError::PeerId)?;
        let inner = InnerProtocol::from_byte(inner).ok_or(HopFrameError::InnerProtocol)?;
        Ok(Self { kind, inner, peer })
    }
}

/// The answer to the frame of a hop, one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HopCode {
    /// `0x00`: the next byte belongs to the inner channel.
    Ok,
    /// `0x01`: the operator switch is off.
    ForwardingOff,
    /// `0x02`: a wrong kind, or a `PeerId` that is not canonical.
    Malformed,
    /// `0x03`: the inner protocol is not in the closed list.
    ProtocolNotAllowed,
    /// `0x04`: a limit about the requester or about the forwarder as a whole.
    Busy,
    /// `0x05`: the target is the requester or the forwarder.
    NotAllowed,
    /// `0x06`: any reason that is about the target. It does not say which.
    TargetUnavailable,
}

impl HopCode {
    /// The code that `byte` is. Any other byte is no answer.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::ForwardingOff),
            0x02 => Some(Self::Malformed),
            0x03 => Some(Self::ProtocolNotAllowed),
            0x04 => Some(Self::Busy),
            0x05 => Some(Self::NotAllowed),
            0x06 => Some(Self::TargetUnavailable),
            _ => None,
        }
    }

    /// The byte of the code.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Ok => 0x00,
            Self::ForwardingOff => 0x01,
            Self::Malformed => 0x02,
            Self::ProtocolNotAllowed => 0x03,
            Self::Busy => 0x04,
            Self::NotAllowed => 0x05,
            Self::TargetUnavailable => 0x06,
        }
    }
}

impl From<HopFrameError> for HopCode {
    /// What a forwarder answers to a frame that it refuses.
    fn from(error: HopFrameError) -> Self {
        match error {
            HopFrameError::Kind | HopFrameError::PeerId => Self::Malformed,
            HopFrameError::InnerProtocol => Self::ProtocolNotAllowed,
        }
    }
}

/// Why an opening frame closes the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpeningError {
    /// Not the one length of the network.
    #[error("the opening frame has the wrong length: {0}")]
    Length(usize),
    /// Any version but `0x01`. An ordinary connection starts with `0x13`.
    #[error("the version of the path is not known: {0:#04x}")]
    Version(u8),
    /// Not the inner protocol of the delivery, or not the status `0x00`.
    #[error("the second byte of the opening frame is refused: {0:#04x}")]
    Second(u8),
}

/// Who sends an opening frame. It fixes the second byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpeningBy {
    /// The requester, with the inner protocol that the hop frames named.
    Requester(InnerProtocol),
    /// The target, with its status `0x00`.
    Target,
}

impl OpeningBy {
    /// The one second byte that this end may send.
    const fn second_byte(self) -> u8 {
        match self {
            Self::Requester(inner) => inner as u8,
            Self::Target => STATUS_OK,
        }
    }
}

/// The first frame of each end inside the inner channel. It has a proof on the
/// public network and none on a private one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    /// Who sends it.
    pub by: OpeningBy,
    /// The node proof of the sender.
    pub proof: Option<[u8; PATH_PROOF_BYTES]>,
}

impl Opening {
    /// The length of the frame on a network that has node proofs, or none.
    #[must_use]
    pub const fn len_on(has_proofs: bool) -> usize {
        if has_proofs {
            PUBLIC_OPENING_BYTES
        } else {
            PRIVATE_OPENING_BYTES
        }
    }

    /// The frame as it is sent.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![OPENING_VERSION, self.by.second_byte()];
        bytes.extend(self.proof.iter().flatten());
        bytes
    }

    /// Reads the frame that `by` has to send on a network that has node proofs,
    /// or none: the version, the length, the second byte.
    ///
    /// # Errors
    /// [`OpeningError`], the first failing check.
    pub fn decode(by: OpeningBy, has_proofs: bool, bytes: &[u8]) -> Result<Self, OpeningError> {
        match bytes {
            [version, ..] if *version != OPENING_VERSION => Err(OpeningError::Version(*version)),
            [_, second, proof @ ..] if bytes.len() == Self::len_on(has_proofs) => {
                if *second != by.second_byte() {
                    return Err(OpeningError::Second(*second));
                }
                // Without node proofs nothing is left, which is no proof.
                let proof = proof.try_into().ok();
                Ok(Self { by, proof })
            }
            _ => Err(OpeningError::Length(bytes.len())),
        }
    }
}

#[cfg(test)]
mod tests;
