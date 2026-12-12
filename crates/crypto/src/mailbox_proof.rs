// SPDX-License-Identifier: AGPL-3.0-only
//! What the mailbox proofs share (ADR 0021 sections 2.4, 2.5, 2.7 and 2.8, ADR
//! 0025 section 2.6.5): the typed error and the node-bound message layout of
//! the two read proofs and of the linking close proof.
//!
//! The proofs: [`crate::mailbox_write_proof`], [`crate::mailbox_read_proof`],
//! [`crate::intro_read_proof`], the confirms [`crate::mailbox_confirm_proof`]
//! and [`crate::intro_confirm_proof`], the linking close proof
//! (`close_proof::LinkingCloseProof`) and the notify subscribes
//! [`crate::mailbox_notify_proof`] and [`crate::intro_notify_proof`] (ADR 0036
//! rule 3). Each has a fixed layout and no signed message is parsed back from
//! received bytes: the verifier rebuilds the signed bytes from the values it
//! holds, so one value has one encoding. Signers and messages: ADR 0021
//! section 2.5.3, `mailbox_proof.rs`.

use pigeon_proto::challenge::node_peer_id_length_prefix;
use thiserror::Error;

/// Why a mailbox proof could not be built, was not read, or was refused. It
/// carries no key, signature, nonce or peer id byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MailboxProofError {
    /// The node peer id is empty or longer than 255 bytes, so it has no
    /// one-byte length prefix (ADR 0021 section 2.4).
    #[error("the node peer id must be 1 to 255 bytes")]
    NodePeerId,
    /// The signature is not exactly 64 bytes, has a scalar `s >= L`, or does
    /// not verify under the key it is checked with.
    #[error("the proof signature is not valid")]
    InvalidSignature,
    /// A blob digest is not exactly 32 bytes.
    #[error("a blob digest is exactly 32 bytes")]
    DigestLength,
    /// A stored write proof is not exactly 72 bytes.
    #[error("a stored write proof is exactly 72 bytes")]
    StoredProofLength,
    /// A notify subscribe is not exactly its fixed length (96 bytes for a
    /// mailbox, 97 for an intro queue), or names a device id outside 1 to 127
    /// (ADR 0036 rule 3).
    #[error("the notify subscribe does not have its fixed layout")]
    SubscribeLayout,
    /// Signing refused, the key's public half is not derivable, or the fresh
    /// signature did not verify.
    #[error("internal error while building a mailbox proof")]
    Internal,
}

/// The signed bytes of a node-bound read proof:
/// `domain || u8 len(node_peer_id) || node_peer_id || tail...`.
///
/// The peer id is the only variable-length field, so it gets a one-byte length
/// prefix, the one the retired `pigeon.mailbox-get.v1` proof message had (ADR
/// 0001 [A21]). That message is not built or signed anywhere; only its
/// layout lives on here.
/// `node_peer_id` must be the peer id that the authenticated connection to the
/// node proved, never one the node names in a message.
pub(crate) fn node_bound_message(
    domain: &[u8],
    node_peer_id: &[u8],
    tail: &[&[u8]],
) -> Result<Vec<u8>, MailboxProofError> {
    let length_prefix =
        node_peer_id_length_prefix(node_peer_id).ok_or(MailboxProofError::NodePeerId)?;
    let tail_len: usize = tail.iter().map(|part| part.len()).sum();
    let mut message = Vec::with_capacity(domain.len() + 1 + node_peer_id.len() + tail_len);
    message.extend_from_slice(domain);
    message.push(length_prefix);
    message.extend_from_slice(node_peer_id);
    for part in tail {
        message.extend_from_slice(part);
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_records::linking_bundle::close_proof::LinkingCloseProof;
    use crate::intro_confirm_proof::IntroConfirmProof;
    use crate::intro_read_proof::IntroReadProof;
    use crate::mailbox_confirm_proof::MailboxConfirmProof;
    use crate::mailbox_read_proof::MailboxReadProof;
    use crate::mailbox_write_proof::MailboxWriteProof;

    #[test]
    fn the_message_is_domain_length_peer_id_and_tail() {
        let message = node_bound_message(b"dom", &[7, 8], &[&[1, 2], &[3]]).expect("message");
        assert_eq!(message, [b'd', b'o', b'm', 2, 7, 8, 1, 2, 3]);
    }

    /// Wiring: the peer id passes the length rule, whose case table is in the
    /// `limits` module of `pigeon-proto`. The proofs that call
    /// [`node_bound_message`] (mailbox read, intro read and linking close) keep
    /// one wiring test each.
    #[test]
    fn a_peer_id_outside_the_length_rule_is_refused() {
        assert_eq!(
            node_bound_message(b"dom", &[9_u8; 256], &[]),
            Err(MailboxProofError::NodePeerId)
        );
    }

    /// Each proof wraps its own parser; a length is the only thing a parse
    /// reads (`s < L` is a check of `verify`).
    #[test]
    fn every_proof_refuses_a_signature_that_is_not_64_bytes_at_parse() {
        type Parse = fn(&[u8]) -> Result<(), MailboxProofError>;
        let proofs: [(&str, Parse); 6] = [
            ("intro read", |bytes| {
                IntroReadProof::from_bytes(bytes).map(drop)
            }),
            ("mailbox read", |bytes| {
                MailboxReadProof::from_bytes(bytes).map(drop)
            }),
            ("intro confirm", |bytes| {
                IntroConfirmProof::from_bytes(bytes).map(drop)
            }),
            ("mailbox confirm", |bytes| {
                MailboxConfirmProof::from_bytes(bytes).map(drop)
            }),
            ("mailbox write", |bytes| {
                MailboxWriteProof::from_parts(1, bytes).map(drop)
            }),
            ("linking close", |bytes| {
                LinkingCloseProof::from_bytes(bytes).map(drop)
            }),
        ];
        for (proof, parse) in proofs {
            for length in [0, 63, 65, 72] {
                assert_eq!(
                    parse(&vec![1; length]),
                    Err(MailboxProofError::InvalidSignature),
                    "{proof}: {length} bytes"
                );
            }
        }
    }

    #[test]
    fn every_error_has_a_message() {
        for error in [
            MailboxProofError::NodePeerId,
            MailboxProofError::InvalidSignature,
            MailboxProofError::DigestLength,
            MailboxProofError::StoredProofLength,
            MailboxProofError::SubscribeLayout,
            MailboxProofError::Internal,
        ] {
            assert_ne!(error.to_string(), "");
        }
    }
}
