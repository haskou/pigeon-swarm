// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time challenge that guards `Get` and `Register` (spec §4.5:
//! "reading requires signing a challenge") and the exact bytes the mailbox key
//! signs for each.
//!
//! The node issues a [`ChallengeNonce`] on request. The reader signs
//! [`get_proof_message`] with the mailbox key and sends the signature as
//! `auth_proof` together with the nonce. Node and client build the message
//! with this one function, so they cannot drift apart. Registering a mailbox
//! works the same way with [`register_proof_message`]: the signature proves
//! that the registrant holds the private half of the key it registers.
//!
//! This module depends only on the shared identifier, error and limit modules,
//! never on [`crate::mailbox`], which builds its `Get` and `Challenge` messages
//! from the types here.

use std::fmt;

pub use crate::limits::{CHALLENGE_NONCE_BYTES, MAILBOX_PUBLIC_KEY_BYTES, MAX_NODE_PEER_ID_BYTES};
use crate::{error::ProtoError, mailbox_id::MailboxId};

/// Domain-separation prefix of the signed message. A signature made for
/// another purpose with the same key can never be replayed as a `Get` proof,
/// and a new message layout must use a new label (`.v2`).
pub const GET_PROOF_DOMAIN: &[u8] = b"pigeon.mailbox-get.v1";

/// Domain-separation prefix of the `Register` proof of possession. It is not a
/// prefix of [`GET_PROOF_DOMAIN`] or the other way round, so a `Get` proof can
/// never be replayed as a `Register` proof or the reverse.
pub const REGISTER_PROOF_DOMAIN: &[u8] = b"pigeon.mailbox-register.v1";

/// A one-time nonce issued by a node for one mailbox.
///
/// Not secret (an attacker who sees it still needs the mailbox key), but the
/// `Debug` form shows only the first four bytes, like [`MailboxId`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeNonce([u8; CHALLENGE_NONCE_BYTES]);

impl ChallengeNonce {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; CHALLENGE_NONCE_BYTES]) -> Self {
        Self(bytes)
    }

    /// Checks the length of a slice from the wire.
    ///
    /// # Errors
    /// [`ProtoError::InvalidChallengeNonce`] unless `bytes` is exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtoError> {
        <[u8; CHALLENGE_NONCE_BYTES]>::try_from(bytes)
            .map(Self)
            .map_err(|_| ProtoError::InvalidChallengeNonce(bytes.len()))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CHALLENGE_NONCE_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ChallengeNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ChallengeNonce({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Ask a node for a challenge to read a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeRequest {
    /// The mailbox the reader wants to read.
    pub mailbox_id: MailboxId,
}

/// The bytes the mailbox key signs to read `mailbox_id` from one node.
///
/// ```text
/// "pigeon.mailbox-get.v1" || len(node_peer_id) as u8 || node_peer_id
///                         || mailbox_id (32) || nonce (32)
/// ```
///
/// The domain prefix separates this use of the key from every other. The node
/// peer id binds the proof to the node that issued the challenge, so a
/// malicious node cannot forward a challenge from another node to the reader
/// and use the answer there. The peer id is the only variable-length part, so
/// it gets a length prefix: the layout parses without relying on the total
/// length, and a future field after the nonce cannot make two inputs collide.
///
/// `node_peer_id` is the binary form of the node's `libp2p` peer id.
///
/// # Errors
/// [`ProtoError::InvalidNodePeerId`] when `node_peer_id` is empty or longer
/// than [`MAX_NODE_PEER_ID_BYTES`].
pub fn get_proof_message(
    node_peer_id: &[u8],
    mailbox_id: &MailboxId,
    nonce: &ChallengeNonce,
) -> Result<Vec<u8>, ProtoError> {
    let peer_id_len = peer_id_length_prefix(node_peer_id)?;
    let mut message = Vec::with_capacity(
        GET_PROOF_DOMAIN.len()
            + 1
            + node_peer_id.len()
            + mailbox_id.as_bytes().len()
            + nonce.0.len(),
    );
    message.extend_from_slice(GET_PROOF_DOMAIN);
    message.push(peer_id_len);
    message.extend_from_slice(node_peer_id);
    message.extend_from_slice(mailbox_id.as_bytes());
    message.extend_from_slice(nonce.as_bytes());
    Ok(message)
}

/// The bytes the mailbox key signs to register `mailbox_id` with
/// `public_key` at one node: the proof of possession of that key.
///
/// ```text
/// "pigeon.mailbox-register.v1" || len(node_peer_id) as u8 || node_peer_id
///                              || mailbox_id (32) || public_key (33) || nonce (32)
/// ```
///
/// The public key is inside the message, so a signature made for one key
/// cannot be presented with another. Everything else is bound as in
/// [`get_proof_message`], and the layout is parsed the same way.
///
/// # Which peer id to pass
/// `node_peer_id` must be the peer id that the `libp2p` connection to the
/// node authenticated (the one the client dialled and the Noise handshake
/// proved), **never** a value taken from a message field or from anything the
/// node says in a payload. A client that took it from the node's own words
/// would let a malicious node name another node and use the registration
/// proof there. The node builds the same message with its own peer id.
///
/// `node_peer_id` is the binary form of the node's `libp2p` peer id.
///
/// # Errors
/// [`ProtoError::InvalidNodePeerId`] when `node_peer_id` is empty or longer
/// than [`MAX_NODE_PEER_ID_BYTES`].
pub fn register_proof_message(
    node_peer_id: &[u8],
    mailbox_id: &MailboxId,
    public_key: &[u8; MAILBOX_PUBLIC_KEY_BYTES],
    nonce: &ChallengeNonce,
) -> Result<Vec<u8>, ProtoError> {
    let peer_id_len = peer_id_length_prefix(node_peer_id)?;
    let mut message = Vec::with_capacity(
        REGISTER_PROOF_DOMAIN.len()
            + 1
            + node_peer_id.len()
            + mailbox_id.as_bytes().len()
            + public_key.len()
            + nonce.0.len(),
    );
    message.extend_from_slice(REGISTER_PROOF_DOMAIN);
    message.push(peer_id_len);
    message.extend_from_slice(node_peer_id);
    message.extend_from_slice(mailbox_id.as_bytes());
    message.extend_from_slice(public_key);
    message.extend_from_slice(nonce.as_bytes());
    Ok(message)
}

/// The one-byte length prefix of the node peer id in a signed message.
fn peer_id_length_prefix(node_peer_id: &[u8]) -> Result<u8, ProtoError> {
    u8::try_from(node_peer_id.len())
        .ok()
        .filter(|len| *len > 0)
        .ok_or(ProtoError::InvalidNodePeerId(node_peer_id.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailbox() -> MailboxId {
        MailboxId::new([2; 32])
    }

    fn nonce() -> ChallengeNonce {
        ChallengeNonce::new([3; CHALLENGE_NONCE_BYTES])
    }

    #[test]
    fn the_signed_message_has_the_documented_layout() {
        let message = get_proof_message(&[1, 1, 1], &mailbox(), &nonce()).unwrap();
        let mut expected = b"pigeon.mailbox-get.v1".to_vec();
        expected.push(3);
        expected.extend_from_slice(&[1, 1, 1]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[3; 32]);
        assert_eq!(message, expected);
    }

    #[test]
    fn the_domain_prefix_is_21_ascii_bytes_without_nul() {
        assert_eq!(GET_PROOF_DOMAIN.len(), 21);
        assert!(
            GET_PROOF_DOMAIN
                .iter()
                .all(|byte| (0x20..0x7f).contains(byte))
        );
    }

    #[test]
    fn every_input_changes_the_message() {
        let base = get_proof_message(&[1, 1], &mailbox(), &nonce()).unwrap();
        let other_peer = get_proof_message(&[1, 2], &mailbox(), &nonce()).unwrap();
        let other_mailbox = get_proof_message(&[1, 1], &MailboxId::new([9; 32]), &nonce()).unwrap();
        let other_nonce =
            get_proof_message(&[1, 1], &mailbox(), &ChallengeNonce::new([9; 32])).unwrap();
        for changed in [other_peer, other_mailbox, other_nonce] {
            assert_ne!(changed, base);
        }
    }

    #[test]
    fn the_message_parses_back_into_its_parts_using_the_length_prefix() {
        for peer_id in [vec![1_u8], vec![4; 38], vec![5; MAX_NODE_PEER_ID_BYTES]] {
            let message = get_proof_message(&peer_id, &mailbox(), &nonce()).unwrap();
            let rest = message.strip_prefix(GET_PROOF_DOMAIN).unwrap();
            let (length, rest) = rest.split_first().unwrap();
            let (parsed_peer, rest) = rest.split_at(usize::from(*length));
            let (parsed_mailbox, parsed_nonce) = rest.split_at(32);
            assert_eq!(parsed_peer, peer_id.as_slice());
            assert_eq!(parsed_mailbox, mailbox().as_bytes());
            assert_eq!(parsed_nonce, nonce().as_bytes());
        }
    }

    #[test]
    fn an_empty_or_oversized_peer_id_is_refused() {
        assert_eq!(
            get_proof_message(&[], &mailbox(), &nonce()),
            Err(ProtoError::InvalidNodePeerId(0))
        );
        let too_long = vec![1; MAX_NODE_PEER_ID_BYTES + 1];
        assert_eq!(
            get_proof_message(&too_long, &mailbox(), &nonce()),
            Err(ProtoError::InvalidNodePeerId(MAX_NODE_PEER_ID_BYTES + 1))
        );
        let longest = vec![1; MAX_NODE_PEER_ID_BYTES];
        assert!(get_proof_message(&longest, &mailbox(), &nonce()).is_ok());
    }

    const PUBLIC_KEY: [u8; MAILBOX_PUBLIC_KEY_BYTES] = [5; MAILBOX_PUBLIC_KEY_BYTES];

    #[test]
    fn the_register_message_has_the_documented_layout() {
        let message =
            register_proof_message(&[1, 1, 1], &mailbox(), &PUBLIC_KEY, &nonce()).unwrap();
        let mut expected = b"pigeon.mailbox-register.v1".to_vec();
        expected.push(3);
        expected.extend_from_slice(&[1, 1, 1]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[5; 33]);
        expected.extend_from_slice(&[3; 32]);
        assert_eq!(message, expected);
    }

    #[test]
    fn the_register_domain_is_ascii_and_unrelated_to_the_get_domain() {
        assert_eq!(REGISTER_PROOF_DOMAIN.len(), 26);
        assert!(
            REGISTER_PROOF_DOMAIN
                .iter()
                .all(|byte| (0x20..0x7f).contains(byte))
        );
        assert!(!REGISTER_PROOF_DOMAIN.starts_with(GET_PROOF_DOMAIN));
        assert!(!GET_PROOF_DOMAIN.starts_with(REGISTER_PROOF_DOMAIN));
    }

    #[test]
    fn every_register_input_changes_the_message() {
        let base = register_proof_message(&[1, 1], &mailbox(), &PUBLIC_KEY, &nonce()).unwrap();
        let mut other_key = PUBLIC_KEY;
        other_key[32] ^= 1;
        let changed = [
            register_proof_message(&[1, 2], &mailbox(), &PUBLIC_KEY, &nonce()).unwrap(),
            register_proof_message(&[1, 1], &MailboxId::new([9; 32]), &PUBLIC_KEY, &nonce())
                .unwrap(),
            register_proof_message(&[1, 1], &mailbox(), &other_key, &nonce()).unwrap(),
            register_proof_message(
                &[1, 1],
                &mailbox(),
                &PUBLIC_KEY,
                &ChallengeNonce::new([9; 32]),
            )
            .unwrap(),
        ];
        for message in changed {
            assert_ne!(message, base);
        }
    }

    #[test]
    fn a_get_message_and_a_register_message_never_coincide() {
        let get = get_proof_message(&[1, 1], &mailbox(), &nonce()).unwrap();
        let register = register_proof_message(&[1, 1], &mailbox(), &PUBLIC_KEY, &nonce()).unwrap();
        assert!(!register.starts_with(&get));
        assert!(!get.starts_with(&register));
    }

    #[test]
    fn the_register_message_parses_back_into_its_parts() {
        for peer_id in [vec![1_u8], vec![4; 38], vec![5; MAX_NODE_PEER_ID_BYTES]] {
            let message =
                register_proof_message(&peer_id, &mailbox(), &PUBLIC_KEY, &nonce()).unwrap();
            let rest = message.strip_prefix(REGISTER_PROOF_DOMAIN).unwrap();
            let (length, rest) = rest.split_first().unwrap();
            let (parsed_peer, rest) = rest.split_at(usize::from(*length));
            let (parsed_mailbox, rest) = rest.split_at(32);
            let (parsed_key, parsed_nonce) = rest.split_at(MAILBOX_PUBLIC_KEY_BYTES);
            assert_eq!(parsed_peer, peer_id.as_slice());
            assert_eq!(parsed_mailbox, mailbox().as_bytes());
            assert_eq!(parsed_key, PUBLIC_KEY);
            assert_eq!(parsed_nonce, nonce().as_bytes());
        }
    }

    #[test]
    fn an_empty_or_oversized_peer_id_is_refused_for_register_too() {
        assert_eq!(
            register_proof_message(&[], &mailbox(), &PUBLIC_KEY, &nonce()),
            Err(ProtoError::InvalidNodePeerId(0))
        );
        let too_long = vec![1; MAX_NODE_PEER_ID_BYTES + 1];
        assert_eq!(
            register_proof_message(&too_long, &mailbox(), &PUBLIC_KEY, &nonce()),
            Err(ProtoError::InvalidNodePeerId(MAX_NODE_PEER_ID_BYTES + 1))
        );
    }

    #[test]
    fn a_nonce_must_be_exactly_32_bytes() {
        for len in [0_usize, 1, 31, 33, 64] {
            assert_eq!(
                ChallengeNonce::from_slice(&vec![1; len]),
                Err(ProtoError::InvalidChallengeNonce(len))
            );
        }
        assert_eq!(
            ChallengeNonce::from_slice(&[7; 32]),
            Ok(ChallengeNonce::new([7; 32]))
        );
    }

    #[test]
    fn nonce_debug_is_truncated() {
        let shown = format!("{:?}", ChallengeNonce::new([0xAB; CHALLENGE_NONCE_BYTES]));
        assert_eq!(shown, "ChallengeNonce(abababab..)");
    }
}
