// SPDX-License-Identifier: AGPL-3.0-only
//! Family F6, device linking (ADR 0025): the linking bundle a node serves, the fingerprint and the
//! linking code a user types or scans, and, inside the decrypted provisioning and reply, the
//! payload an existing device sends and the reply a new device sends.
//!
//! The payload carries the account seed and the grants carry private write keys; neither has an
//! exit from its crate by design, so the re-encode takes those bytes from the input and rebuilds
//! every other byte from what the reader returned (as in [`super::grants_and_proofs`]).

use pigeon_core::linking::payload::{PROVISIONING_VERSION, SEED_LEN, parse_payload};
use pigeon_core::linking::reply::{ParsedReply, REPLY_VERSION, parse_reply, read_padded_reply};
use pigeon_core::padding::unpad_ratchet;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::fingerprint::LinkingFingerprint;
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_crypto::session::MAX_PLAINTEXT_BYTES;
use pigeon_sdk::linking_code::LinkingCode;

use super::grants_and_proofs::grant_record_of;
use super::{
    Verdict, base_point, breach, check_agreement, disagreement, fixed_account, over_cap_seed, pick,
    same_bytes, seed,
};

/// The decoders, in selector order.
pub const DECODERS: [&str; 6] = [
    "linking_bundle::LinkingBundle::parse",
    "linking_bundle::LinkingFingerprint::from_bytes",
    "linking_code::LinkingCode::parse",
    "linking::parse_payload",
    "linking::parse_reply",
    "linking::read_padded_reply",
];

/// The kinds of a reply (`pigeon-sdk`, module `linking::wire::reply`).
const KIND_CONFIRMED: u8 = 1;
const KIND_REFUSED: u8 = 2;
/// The bytes of a linking nonce and of the sender of a carried grant.
const NONCE_BYTES: usize = 16;
const GRANT_SENDER_BYTES: usize = 64;

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => LinkingBundle::parse(input).is_ok_and(|bundle| {
            same_bytes(decoder, bundle.as_bytes(), input);
            true
        }),
        1 => LinkingFingerprint::from_bytes(input).is_ok_and(|fingerprint| {
            same_bytes(decoder, fingerprint.as_bytes(), input);
            true
        }),
        2 => code(decoder, input),
        3 => payload(decoder, input),
        4 => reply(decoder, input),
        _ => padded_reply(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

/// A typed code may differ from the canonical text in case and grouping, so the oracle is the fixed
/// point: the canonical text and the display text of a parsed code read back to the same text.
fn code(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let Ok(code) = LinkingCode::parse(text) else {
        return false;
    };
    let canonical = code.to_text();
    for form in [code.to_text(), code.to_display_text()] {
        match LinkingCode::parse(&form) {
            Ok(again) => same_bytes(decoder, again.to_text().as_bytes(), canonical.as_bytes()),
            Err(_) => breach("C1", decoder, "the text of a parsed code does not parse"),
        }
    }
    true
}

fn payload(decoder: &'static str, input: &[u8]) -> bool {
    let Some(sender) = fixed_account() else {
        crate::breach::harness_fault("the sender account cannot be built");
    };
    let Ok(payload) = parse_payload(input, sender) else {
        return false;
    };
    let header_end = 1 + SEED_LEN;
    let Some(seed_bytes) = input.get(1..header_end) else {
        breach(
            "C1",
            decoder,
            "an accepted payload is shorter than its header",
        );
    };
    let mut rebuilt = vec![PROVISIONING_VERSION];
    rebuilt.extend_from_slice(seed_bytes);
    rebuilt.extend_from_slice(payload.nonce());
    rebuilt.extend_from_slice(&payload.total_grant_count().to_be_bytes());
    let Ok(count) = u16::try_from(payload.grants().len()) else {
        breach("C1", decoder, "more grants than the count holds");
    };
    rebuilt.extend_from_slice(&count.to_be_bytes());
    for entry in payload.grants() {
        rebuilt.extend_from_slice(entry.sender().account_id());
        rebuilt.extend_from_slice(entry.sender().device_key_hash());
        let record = input.get(rebuilt.len()..).unwrap_or_default();
        rebuilt.extend_from_slice(&grant_record_of(decoder, entry.grant(), record));
    }
    let Ok(correspondents) = u16::try_from(payload.correspondents().len()) else {
        breach("C1", decoder, "more correspondents than the count holds");
    };
    rebuilt.extend_from_slice(&correspondents.to_be_bytes());
    for account in payload.correspondents() {
        rebuilt.extend_from_slice(account);
    }
    same_bytes(decoder, &rebuilt, input);
    true
}

/// The bytes of a parsed reply, with the private key bytes of each grant taken from `input`.
fn reply_bytes(decoder: &'static str, reply: &ParsedReply, input: &[u8]) -> Vec<u8> {
    match reply {
        ParsedReply::Refused => vec![REPLY_VERSION, KIND_REFUSED],
        ParsedReply::Confirmed(confirmed) => {
            let mut rebuilt = vec![REPLY_VERSION, KIND_CONFIRMED];
            rebuilt.extend_from_slice(&confirmed.device_key().serialize());
            let Ok(count) = u8::try_from(confirmed.grants().len()) else {
                breach("C1", decoder, "more grants than the count holds");
            };
            rebuilt.push(count);
            for grant in confirmed.grants() {
                let record = input.get(rebuilt.len()..).unwrap_or_default();
                rebuilt.extend_from_slice(&grant_record_of(decoder, grant, record));
            }
            rebuilt
        }
    }
}

fn reply(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(reply) = parse_reply(input) else {
        return false;
    };
    same_bytes(decoder, &reply_bytes(decoder, &reply, input), input);
    true
}

/// The padded reader is the plain ratchet unpad and then the strict reader, nothing else.
fn padded_reply(decoder: &'static str, input: &[u8]) -> bool {
    let unpadded = unpad_ratchet(input).ok();
    let strict = unpadded.map(parse_reply);
    let Ok(reply) = read_padded_reply(input) else {
        check_agreement(
            decoder,
            !matches!(strict, Some(Ok(_))),
            "the padded reader refused what unpad and parse accept",
        );
        return false;
    };
    let (Some(unpadded), Some(Ok(_))) = (unpadded, strict) else {
        disagreement(
            decoder,
            "the padded reader accepted what unpad and parse refuse",
        );
    };
    same_bytes(decoder, &reply_bytes(decoder, &reply, unpadded), unpadded);
    true
}

/// A bundle in the layout of ADR 0025 section 2.2: base-point curve keys, a Kyber key of zero
/// coefficients and signatures nobody checks here.
fn bundle_bytes() -> Vec<u8> {
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(&base_point());
    bytes.extend_from_slice(&base_point());
    bytes.extend_from_slice(&7_u32.to_be_bytes());
    bytes.extend_from_slice(&1_u32.to_be_bytes());
    bytes.extend_from_slice(&base_point());
    bytes.extend_from_slice(&[0x41; 64]);
    bytes.extend_from_slice(&2_u32.to_be_bytes());
    bytes.push(0x0A);
    bytes.extend_from_slice(&[0; 1568]);
    bytes.extend_from_slice(&[0x42; 64]);
    bytes.extend_from_slice(&1_700_000_000_000_u64.to_be_bytes());
    bytes.extend_from_slice(&[0x43; 64]);
    bytes
}

fn grant_record() -> Vec<u8> {
    let mut record = vec![1, 13];
    record.extend_from_slice(b"pigeon-public");
    record.extend_from_slice(&[0x31; 32]);
    record.extend_from_slice(&[0x32; 32]);
    record.extend_from_slice(&7_u64.to_be_bytes());
    record
}

fn payload_bytes() -> Vec<u8> {
    let mut bytes = vec![PROVISIONING_VERSION];
    bytes.extend_from_slice(&[b'a'; SEED_LEN]);
    bytes.extend_from_slice(&[0x51; NONCE_BYTES]);
    bytes.extend_from_slice(&1_u32.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.extend_from_slice(&[0x52; GRANT_SENDER_BYTES]);
    bytes.extend_from_slice(&grant_record());
    bytes.extend_from_slice(&2_u16.to_be_bytes());
    bytes.extend_from_slice(&[0x53; 32]);
    bytes.extend_from_slice(&[0x54; 32]);
    bytes
}

fn confirmed_reply() -> Vec<u8> {
    let mut bytes = vec![REPLY_VERSION, KIND_CONFIRMED];
    bytes.extend_from_slice(&base_point());
    bytes.push(1);
    bytes.extend_from_slice(&grant_record());
    bytes
}

/// A code for a node whose peer id is a public example id of `libp2p`.
fn code_text() -> Option<String> {
    let fingerprint = LinkingFingerprint::from_bytes(&[0x61; 32]).ok()?;
    let identity = IdentityPublicKey::from_serialized(&base_point()).ok()?;
    let code = LinkingCode::new(
        "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
        &LinkingTemporaryId::of(&identity),
        fingerprint,
        [0x62; NONCE_BYTES],
    )
    .ok()?;
    Some(code.to_display_text().to_string())
}

/// The seeds of the family: one accepted input of each decoder.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![
        seed(0, &bundle_bytes()),
        seed(1, &[0x61; 32]),
        seed(3, &payload_bytes()),
        seed(4, &confirmed_reply()),
        seed(4, &[REPLY_VERSION, KIND_REFUSED]),
    ];
    if let Some(text) = code_text() {
        seeds.push(seed(2, text.as_bytes()));
    }
    for reply in [confirmed_reply(), vec![REPLY_VERSION, KIND_REFUSED]] {
        if let Ok(padded) = pigeon_core::padding::pad_ratchet(&reply) {
            seeds.push(seed(5, &padded));
        }
    }
    // The largest cap of the family: the largest padded plaintext of a reply.
    seeds.push(over_cap_seed(5, MAX_PLAINTEXT_BYTES));
    seeds
}
