// SPDX-License-Identifier: AGPL-3.0-only
//! Family F5, the fixed layouts of `pigeon-crypto` that read bytes a peer or another device sent:
//! the write grant record, the public keys (canonical X25519 form, ADR 0001 section 2.9), the
//! 64-byte signatures and proofs, the blob digest, the ML-DSA-87 identity key, the history object
//! header, the public prekey bundle and the object manifest with the first block of its object.
//!
//! A write grant carries a private write key that has no exit from `pigeon-crypto` by design (its
//! bytes leave only into a `SecretPayload`, which only a session encrypts). Its re-encode therefore
//! takes the 32 key bytes from the input and rebuilds every other byte from the parsed grant; the
//! key bytes are a fixed-length field read as they are, so they have one encoding.

use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::history::HistoryHeader;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::linking_bundle::close_proof::LinkingCloseProof;
use pigeon_crypto::intro_confirm_proof::IntroConfirmProof;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_confirm_proof::MailboxConfirmProof;
use pigeon_crypto::mailbox_key::{MailboxPublicKey, MailboxSignature};
use pigeon_crypto::mailbox_read_proof::MailboxReadProof;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_crypto::object_blocks::build::ObjectBuilder;
use pigeon_crypto::prekeys::PublicBundle;
use pigeon_crypto::session::binding::SessionBinding;
use pigeon_crypto::write_grant::{ReceivedWriteGrant, WRITE_GRANT_VERSION, WriteGrant};

use pigeon_proto::object_manifest::{
    BlockSize, OBJECT_HASH_BYTES, OBJECT_MANIFEST_BYTES, ObjectManifest, ObjectRoot,
};

use super::{Verdict, base_point, breach, disagreement, harness_fault, pick, same_bytes, seed};

/// The decoders, in selector order.
pub const DECODERS: [&str; 20] = [
    "write_grant::WriteGrant::parse",
    "write_grant::WriteGrant::parse_prefix",
    "identity::IdentityPublicKey::from_serialized",
    "device_auth::DeviceAuthPublicKey::from_serialized",
    "mailbox_key::MailboxPublicKey::from_serialized",
    "mailbox_write_key::MailboxWritePublicKey::from_serialized",
    "device_auth::DeviceAuthSignature::from_bytes",
    "mailbox_key::MailboxSignature::from_bytes",
    "mailbox_read_proof::MailboxReadProof::from_bytes",
    "mailbox_confirm_proof::MailboxConfirmProof::from_bytes",
    "intro_read_proof::IntroReadProof::from_bytes",
    "intro_confirm_proof::IntroConfirmProof::from_bytes",
    "linking_bundle::close_proof::LinkingCloseProof::from_bytes",
    "session::binding::SessionBinding::from_bytes",
    "mailbox_write_proof::BlobDigest::from_bytes",
    "identity_pq::IdentityPqPublicKey::from_bytes",
    "history::HistoryHeader::parse",
    "prekeys::PublicBundle::from_bytes",
    "write_grant::WriteGrant::parse_prefix of two records",
    "object_blocks::VerifiedManifest::open + accept",
];

/// Bytes of the mailbox id and the private key of a grant record.
const MAILBOX_ID_BYTES: usize = 32;
const PRIVATE_KEY_BYTES: usize = 32;

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let read: Option<Vec<u8>> = match index {
        0 => WriteGrant::parse(input)
            .ok()
            .map(|grant| grant_record_of(decoder, &grant, input)),
        1 => {
            return Some(Verdict {
                decoder,
                accepted: prefix(decoder, input),
            });
        }
        2 => IdentityPublicKey::from_serialized(input)
            .ok()
            .map(|key| key.serialize().to_vec()),
        3 => DeviceAuthPublicKey::from_serialized(input)
            .ok()
            .map(|key| key.serialize().to_vec()),
        4 => MailboxPublicKey::from_serialized(input)
            .ok()
            .map(|key| key.serialize().to_vec()),
        5 => MailboxWritePublicKey::from_serialized(input)
            .ok()
            .map(|key| key.serialize().to_vec()),
        6 => DeviceAuthSignature::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        7 => MailboxSignature::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        8 => MailboxReadProof::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        9 => MailboxConfirmProof::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        10 => IntroReadProof::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        11 => IntroConfirmProof::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        12 => LinkingCloseProof::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        13 => SessionBinding::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        14 => BlobDigest::from_bytes(input)
            .ok()
            .map(|value| value.as_bytes().to_vec()),
        15 => IdentityPqPublicKey::from_bytes(input)
            .ok()
            .map(|key| key.as_bytes().to_vec()),
        // The header is the first 35 bytes; the chunks after it are not the header's to read.
        16 => HistoryHeader::parse(input).ok().map(|header| {
            let mut bytes = header.to_bytes().to_vec();
            bytes.extend_from_slice(input.get(bytes.len()..).unwrap_or_default());
            bytes
        }),
        17 => match PublicBundle::from_bytes(input).map(|bundle| bundle.to_bytes()) {
            Ok(Ok(bytes)) => Some(bytes),
            Ok(Err(_)) => breach("C1", decoder, "an accepted bundle does not encode"),
            Err(_) => None,
        },
        18 => {
            return Some(Verdict {
                decoder,
                accepted: two_records(decoder, input),
            });
        }
        _ => {
            return Some(Verdict {
                decoder,
                accepted: first_block(decoder, input),
            });
        }
    };
    let accepted = read.is_some_and(|encoded| {
        same_bytes(decoder, &encoded, input);
        true
    });
    Some(Verdict { decoder, accepted })
}

/// The record of `grant`, with the private key bytes taken from `record`, the bytes it was read
/// from (module documentation).
///
/// # Panics
///
/// With a HIGH breach when the parsed grant does not fit the record it came from.
#[must_use]
pub fn grant_record_of(
    decoder: &'static str,
    grant: &ReceivedWriteGrant,
    record: &[u8],
) -> Vec<u8> {
    let network_id = grant.network_id().as_bytes();
    let Ok(network_id_len) = u8::try_from(network_id.len()) else {
        breach(
            "C1",
            decoder,
            "a parsed network id is longer than its length byte holds",
        );
    };
    let key_at = 2 + network_id.len() + MAILBOX_ID_BYTES;
    let Some(key) = record.get(key_at..key_at + PRIVATE_KEY_BYTES) else {
        breach("C1", decoder, "a parsed record is shorter than its fields");
    };
    let mut bytes = vec![WRITE_GRANT_VERSION, network_id_len];
    bytes.extend_from_slice(network_id);
    bytes.extend_from_slice(grant.mailbox_id().as_bytes());
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(&grant.registration_version().to_be_bytes());
    let node = grant.node().as_bytes();
    let Ok(node_len) = u8::try_from(node.len()) else {
        breach(
            "C1",
            decoder,
            "a parsed node is longer than its length byte holds",
        );
    };
    bytes.push(node_len);
    bytes.extend_from_slice(node);
    if grant.encoded_len() != bytes.len() {
        breach(
            "C1",
            decoder,
            "the encoded length of a parsed grant is not its record length",
        );
    }
    bytes
}

/// The prefix reader takes one record off the front: what it took is a whole record the strict
/// reader accepts as the same grant.
fn prefix(decoder: &'static str, input: &[u8]) -> bool {
    let Ok((grant, used)) = WriteGrant::parse_prefix(input) else {
        return false;
    };
    let Some(record) = input.get(..used) else {
        disagreement(
            decoder,
            "the prefix reader took more bytes than it was given",
        );
    };
    let prefix_record = grant_record_of(decoder, &grant, record);
    match WriteGrant::parse(record) {
        Ok(strict) if grant_record_of(decoder, &strict, record) == prefix_record => {}
        Ok(_) | Err(_) => disagreement(
            decoder,
            "the strict reader disagrees with the prefix reader",
        ),
    }
    same_bytes(decoder, &prefix_record, record);
    true
}

/// Two records one after the other, as the linking reply and payload carry them: the prefix reader
/// cuts the first exactly where the second starts.
fn two_records(decoder: &'static str, input: &[u8]) -> bool {
    let Ok((first, used)) = WriteGrant::parse_prefix(input) else {
        return false;
    };
    let rest = input.get(used..).unwrap_or_default();
    let Ok((second, second_used)) = WriteGrant::parse_prefix(rest) else {
        return false;
    };
    let mut rebuilt = grant_record_of(decoder, &first, input);
    rebuilt.extend_from_slice(&grant_record_of(decoder, &second, rest));
    same_bytes(
        decoder,
        &rebuilt,
        input.get(..used + second_used).unwrap_or_default(),
    );
    true
}

/// An object root, a manifest, the proof of block 0 and block 0, one after the other. No input
/// finds the root of a changed manifest, so the fields of every manifest are read without it too.
fn first_block(decoder: &'static str, input: &[u8]) -> bool {
    let Some((root, rest)) = input.split_first_chunk::<OBJECT_HASH_BYTES>() else {
        return false;
    };
    let (manifest, block_and_proof) = rest.split_at(rest.len().min(OBJECT_MANIFEST_BYTES));
    if let Ok(fields) = ObjectManifest::decode(manifest) {
        same_bytes(decoder, &fields.encode(), manifest);
    }
    let Ok(opened) = VerifiedManifest::open(&ObjectRoot::new(*root), manifest) else {
        return false;
    };
    let Ok(mut range) = opened.range(0, 1) else {
        breach("C1", decoder, "an opened manifest has no first block");
    };
    let proof_len = opened.manifest().proof_len(0);
    let Some((proof, block)) = block_and_proof.split_at_checked(proof_len) else {
        return false;
    };
    let Ok(verified) = range.accept(proof, block) else {
        return false;
    };
    let encoded = opened.manifest().encode();
    let parts = [&root[..], &encoded, proof, verified.bytes()];
    same_bytes(decoder, &parts.concat(), input);
    true
}

/// The input of [`first_block`] for an object of one block.
fn one_block_object() -> Vec<u8> {
    let block = [0x66; 100];
    let mut builder = ObjectBuilder::new(BlockSize::MIN);
    let Ok((built, _)) = builder.push(&block).and_then(|()| builder.finish()) else {
        harness_fault("an object of one block is refused");
    };
    let manifest = built.manifest().encode();
    [&built.object_root().as_bytes()[..], &manifest, &block].concat()
}

/// A write-grant record of version 1 for `network_id` (at most 255 bytes), in the layout of
/// `pigeon-crypto`: mailbox id `0x31` x 32, private key `0x32` x 32, registration version 7, node
/// `node-a`. The seed record of this family and of [`super::opened_payload`].
#[must_use]
pub fn grant_record(network_id: &[u8]) -> Vec<u8> {
    let mut record = vec![WRITE_GRANT_VERSION];
    record.push(u8::try_from(network_id.len()).unwrap_or(u8::MAX));
    record.extend_from_slice(network_id);
    record.extend_from_slice(&[0x31; MAILBOX_ID_BYTES]);
    record.extend_from_slice(&[0x32; PRIVATE_KEY_BYTES]);
    record.extend_from_slice(&7_u64.to_be_bytes());
    record.push(6);
    record.extend_from_slice(b"node-a");
    record
}

/// A bundle in the fixed layout of `pigeon-crypto` (`bundle_wire`, its module documentation):
/// base-point curve keys, a Kyber key of zero coefficients, no one-time prekey.
fn bundle_bytes() -> Vec<u8> {
    let mut bytes = vec![2];
    bytes.extend_from_slice(&7_u32.to_be_bytes());
    bytes.extend_from_slice(&[1, 0]);
    bytes.extend_from_slice(&1_u32.to_be_bytes());
    bytes.extend_from_slice(&base_point());
    bytes.extend_from_slice(&[0x41; 64]);
    bytes.extend_from_slice(&2_u32.to_be_bytes());
    bytes.push(0x0A);
    bytes.extend_from_slice(&[0; 1568]);
    bytes.extend_from_slice(&[0x42; 64]);
    bytes.extend_from_slice(&base_point());
    bytes
}

/// The seeds of the family: one accepted input of each decoder.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let grant = grant_record(b"pigeon-public");
    let mut prefixed = grant.clone();
    prefixed.extend_from_slice(&[0x55; 9]);
    let mut two = grant_record(b"pigeon-private-1");
    two.extend_from_slice(&grant);
    let mut history = HistoryHeader::current([0x61; 32]).to_bytes().to_vec();
    history.extend_from_slice(&[0x62; 48]);
    let mut seeds = vec![seed(0, &grant), seed(1, &prefixed), seed(18, &two)];
    for index in 2..=5 {
        seeds.push(seed(index, &base_point()));
    }
    for index in 6..=13 {
        seeds.push(seed(index, &[0x63; 64]));
    }
    seeds.push(seed(14, &[0x64; 32]));
    seeds.push(seed(15, &[0x65; 2592]));
    seeds.push(seed(16, &history));
    seeds.push(seed(17, &bundle_bytes()));
    seeds.push(seed(19, &one_block_object()));
    seeds
}
