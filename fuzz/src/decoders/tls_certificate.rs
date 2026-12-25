// SPDX-License-Identifier: AGPL-3.0-only
//! Family F14, the certificate of a `libp2p` TLS handshake (`vendor/libp2p-tls`):
//! `certificate::parse`, which both ends of every TCP and QUIC connection run on the certificate of
//! a peer that has proved nothing yet. Byte 0 picks the one decoder, the rest is the DER bytes.
//!
//! Oracles C10 and C11 (`docs/security/fuzzing.md`, "Decoder targets") judge an accepted
//! certificate: the peer id is the one of the key in its `libp2p` extension, and that key signed
//! the key of the certificate. They read the extension with [`der`], never with the parser under
//! test.

use libp2p::PeerId;
use libp2p::identity::PublicKey;
use libp2p::tls::certificate::{self, ParseError};

use super::{Verdict, breach, pick, seed};

pub mod der;
pub mod seed_cases;

/// The decoders, in selector order.
pub const DECODERS: [&str; 1] = ["libp2p::tls::certificate::parse"];

/// The object identifier 1.3.6.1.4.1.53594.1.1 of the `libp2p` extension, encoded.
pub const LIBP2P_EXTENSION: [u8; 10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xA2, 0x5A, 0x01, 0x01];
/// What the host key signs, before the subject key info of the certificate (the `libp2p` TLS
/// specification).
pub const SIGNING_PREFIX: &[u8] = b"libp2p-tls-handshake:";
/// The start of the peer id of an Ed25519 key: an identity multihash of 36 bytes, then the fixed
/// bytes of the key's one encoding. The 32 bytes of the key follow.
const ED25519_PEER_ID_START: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

/// What the `libp2p` extension of a certificate claims, and the key the claim is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostClaim<'a> {
    /// The host key, in the encoding of `libp2p`.
    pub host_key: &'a [u8],
    /// The signature the extension carries.
    pub signature: &'a [u8],
    /// The subject key info of the certificate, whole.
    pub subject_key_info: &'a [u8],
}

/// The claim of `certificate`, read by the harness; `None` when it holds none that can be read.
#[must_use]
pub fn host_claim(certificate: &[u8]) -> Option<HostClaim<'_>> {
    let (whole, _rest) = der::split_first(certificate)?;
    let (signed, _signature) = der::split_first(whole.content)?;
    let mut fields = der::elements(signed.content)?;
    if fields.first()?.tag == der::CONTEXT_0 {
        fields.remove(0);
    }
    // Serial number, algorithm, issuer, validity, subject, then the subject key info.
    let subject_key_info = fields.get(5)?.whole;
    let extensions = fields.iter().find(|field| field.tag == der::CONTEXT_3)?;
    let (list, _rest) = der::split_first(extensions.content)?;
    let value = der::elements(list.content)?.iter().find_map(|extension| {
        let parts = der::elements(extension.content)?;
        (parts.first()?.content == LIBP2P_EXTENSION).then_some(parts.last()?.content)
    })?;
    let (signed_key, _rest) = der::split_first(value)?;
    match der::elements(signed_key.content)?[..] {
        [host_key, signature] => Some(HostClaim {
            host_key: host_key.content,
            signature: signature.content,
            subject_key_info,
        }),
        _ => None,
    }
}

/// Oracles C10 and C11 on a certificate the parser accepted as the one of `peer_id`.
///
/// # Panics
///
/// With a HIGH breach of C10 when `peer_id` is not the one encoding of the Ed25519 key in the
/// extension (the product build reads no other key type), and of C11 when that key did not sign
/// the subject key info.
pub fn check_accepted(certificate: &[u8], peer_id: &PeerId) {
    let decoder = DECODERS[0];
    let Some(claim) = host_claim(certificate) else {
        breach(
            "C10",
            decoder,
            "accepted, and the harness reads no host key in it",
        );
    };
    let Ok(host_key) = PublicKey::try_decode_protobuf(claim.host_key) else {
        breach(
            "C10",
            decoder,
            "accepted with a host key that does not decode",
        );
    };
    let Ok(ed25519) = host_key.clone().try_into_ed25519() else {
        breach(
            "C10",
            decoder,
            "accepted with a host key that is not Ed25519",
        );
    };
    if peer_id.to_bytes() != [&ED25519_PEER_ID_START[..], &ed25519.to_bytes()].concat() {
        breach("C10", decoder, "the peer id is not the one of the host key");
    }
    if !host_key.verify(
        &[SIGNING_PREFIX, claim.subject_key_info].concat(),
        claim.signature,
    ) {
        breach(
            "C11",
            decoder,
            "accepted, and the host key did not sign its key",
        );
    }
}

/// Parses `certificate` with every oracle armed.
///
/// # Errors
///
/// The refusal of the parser.
pub fn read(certificate: &[u8]) -> Result<PeerId, ParseError> {
    let peer_id = certificate::parse(&certificate.into())?.peer_id();
    check_accepted(certificate, &peer_id);
    Ok(peer_id)
}

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, certificate) = bytes.split_first()?;
    let (_, decoder) = pick(selector, &DECODERS);
    Some(Verdict {
        decoder,
        accepted: read(certificate).is_ok(),
    })
}

/// The seeds: the certificate of each [`seed_cases::cases`].
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    seed_cases::cases()
        .iter()
        .map(|case| seed(0, &case.certificate))
        .collect()
}
