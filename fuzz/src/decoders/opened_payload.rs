// SPDX-License-Identifier: AGPL-3.0-only
//! Family F10, the payload of a device-bound message after its decrypt: the reader of the payload
//! envelope of `pigeon-core` (`OpenedPayload::read`) with its kind rule, the write-grant body and
//! the own-device grant batch (`grant_batch::read`, spec section 3.8.11). Both readers are private
//! to `pigeon-core` and run only on a payload a real session decrypted, so the family seals every
//! input on a real libsignal session and opens it through the one public entry,
//! `Inbox::open_established` ([`pair`]).
//!
//! Decoder 0 seals the input from a device of another account, decoder 1 from another device of
//! the receiver's own account; the kind rule makes them read different kinds. An input is the
//! unpadded payload. The oracles:
//! - C1: an accepted payload is rebuilt from what the open handed out (the text, the write grant,
//!   the batch entries, the message id, the delivery acknowledgement and the sender time) with the
//!   envelope's own header writer (`entry_header`), and the rebuilt bytes are the input. A write
//!   key has no exit from `pigeon-crypto`, so its 32 bytes are taken from the input at the offset
//!   the rebuilt bytes give it, as in [`super::grants_and_proofs`];
//! - C4: the two decoders keep the kind rule between them: an own device's payload is exactly one
//!   batch, another account's payload holds none;
//! - every refusal is one of the reader's: an error that is not `PayloadEnvelope` or
//!   `WriteGrant` would mean the input never reached the readers, a harness fault.

pub mod pair;

use pigeon_core::error::CoreError;
use pigeon_core::inbox::OpenOutcome;
use pigeon_core::padding::MAX_RATCHET_PAYLOAD_BYTES;
use pigeon_core::payload::{BATCH_VERSION, OwnGrantBatch};
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_proto::payload_envelope::{
    ENVELOPE_VERSION, PayloadKind, TEXT_BODY_VERSION, entry_header,
};

use self::pair::{Origin, Pairs};
use super::grants_and_proofs::{grant_record, grant_record_of};
use super::{Verdict, breach, check_agreement, over_cap_seed, pick, same_bytes, seed};
use crate::breach::harness_fault;

/// The decoders, in selector order.
pub const DECODERS: [&str; 2] = [
    "inbox::Inbox::open_established from another account (OpenedPayload::read)",
    "inbox::Inbox::open_established from an own device (OpenedPayload::read, grant_batch::read)",
];

/// The bytes of a batch body before its first entry: the version and the 2-byte count
/// (`pigeon_core::payload`, spec section 3.8.11, "The batch").
const BATCH_HEADER_BYTES: usize = 3;

/// The origin of each decoder, in selector order.
const ORIGINS: [Origin; 2] = [Origin::OtherAccount, Origin::OwnDevice];

thread_local! {
    static PAIRS: Pairs = Pairs::new();
}

/// What one open handed out: the text, unless the payload was a control message, the write grant
/// and the own-device batch.
pub struct Opened {
    outcome: OpenOutcome,
    grant: Option<ReceivedWriteGrant>,
    batch: Option<OwnGrantBatch>,
}

impl Opened {
    fn of(mut outcome: OpenOutcome) -> Self {
        let grant = outcome.take_write_grant();
        let batch = outcome.take_own_grant_batch();
        Self {
            outcome,
            grant,
            batch,
        }
    }

    /// The text entry, or `None` for a control message.
    fn text(&self) -> Option<&[u8]> {
        (!self.outcome.is_control()).then_some(self.outcome.plaintext.as_slice())
    }
}

/// Seals `payload` from the sender of `origin` and opens it on the receiver. `None` when the
/// padding refuses the payload, so nothing was sealed.
///
/// # Panics
///
/// With a harness fault when the open fails for another reason than the payload readers'.
#[must_use]
pub fn open(origin: Origin, payload: &[u8]) -> Option<Result<Opened, CoreError>> {
    let opened = PAIRS.with(|pairs| pairs.open(origin, payload))?;
    Some(match opened {
        Ok(outcome) => Ok(Opened::of(outcome)),
        Err(error @ (CoreError::PayloadEnvelope(_) | CoreError::WriteGrant(_))) => Err(error),
        Err(_) => harness_fault("a sealed payload was refused before its readers ran"),
    })
}

/// Opens the input under the decoder byte 0 picks; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, payload) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match open(ORIGINS[index], payload) {
        Some(Ok(opened)) => {
            check_kind_rule(decoder, ORIGINS[index], &opened);
            check_re_encode(decoder, &opened, payload);
            true
        }
        Some(Err(_)) | None => false,
    };
    Some(Verdict { decoder, accepted })
}

/// Oracle C4 on `opened`, read from `origin`: an own device's payload is exactly one batch, and
/// another account's payload holds no batch.
///
/// # Panics
///
/// With a HIGH breach when the kind rule does not hold.
pub fn check_kind_rule(decoder: &'static str, origin: Origin, opened: &Opened) {
    match origin {
        Origin::OwnDevice => check_agreement(
            decoder,
            opened.text().is_none() && opened.grant.is_none() && opened.batch.is_some(),
            "a payload of an own device was read as more or less than one grant batch",
        ),
        Origin::OtherAccount => check_agreement(
            decoder,
            opened.batch.is_none(),
            "a payload of another account was read with a grant batch",
        ),
    }
}

/// Oracle C1 on `opened`: the payload rebuilt from what the open handed out is `payload`.
///
/// # Panics
///
/// With a HIGH breach when the two differ.
pub fn check_re_encode(decoder: &'static str, opened: &Opened, payload: &[u8]) {
    same_bytes(decoder, &rebuilt(decoder, opened, payload), payload);
}

/// The payload of `opened` in the writer's order (text, write grant, batch, message id,
/// acknowledgement, sender time); the key bytes of each grant record come from `payload` at the
/// offset the rebuilt bytes reach.
fn rebuilt(decoder: &'static str, opened: &Opened, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![ENVELOPE_VERSION];
    if let Some(text) = opened.text() {
        push_header(decoder, &mut bytes, PayloadKind::Text, 1 + text.len());
        bytes.push(TEXT_BODY_VERSION);
        bytes.extend_from_slice(text);
    }
    if let Some(grant) = &opened.grant {
        push_header(
            decoder,
            &mut bytes,
            PayloadKind::WriteGrant,
            grant.encoded_len(),
        );
        push_grant(decoder, &mut bytes, grant, payload);
    }
    if let Some(batch) = &opened.batch {
        let length = batch
            .entries()
            .iter()
            .fold(BATCH_HEADER_BYTES, |total, entry| {
                total
                    + entry.account_id().len()
                    + entry.device_key_hash().len()
                    + entry.grant().encoded_len()
            });
        push_header(decoder, &mut bytes, PayloadKind::OwnGrantBatch, length);
        let Ok(count) = u16::try_from(batch.entries().len()) else {
            breach(
                "C1",
                decoder,
                "a batch holds more entries than its count names",
            );
        };
        bytes.push(BATCH_VERSION);
        bytes.extend_from_slice(&count.to_be_bytes());
        for entry in batch.entries() {
            bytes.extend_from_slice(entry.account_id());
            bytes.extend_from_slice(entry.device_key_hash());
            push_grant(decoder, &mut bytes, entry.grant(), payload);
        }
    }
    for (kind, id) in [
        (PayloadKind::MessageId, opened.outcome.message_id()),
        (PayloadKind::DeliveryAck, opened.outcome.delivery_ack()),
    ] {
        if let Some(id) = id {
            push_header(decoder, &mut bytes, kind, id.as_bytes().len());
            bytes.extend_from_slice(id.as_bytes());
        }
    }
    if let Some(sent_ms) = opened.outcome.sender_time_ms() {
        let body = sent_ms.to_be_bytes();
        push_header(decoder, &mut bytes, PayloadKind::SenderTime, body.len());
        bytes.extend_from_slice(&body);
    }
    bytes
}

/// Appends the entry header of `kind` for a body of `length` bytes.
fn push_header(decoder: &'static str, bytes: &mut Vec<u8>, kind: PayloadKind, length: usize) {
    let Ok(header) = entry_header(kind, length) else {
        breach(
            "C1",
            decoder,
            "an accepted entry has a body its header writer refuses",
        );
    };
    bytes.extend_from_slice(&header);
}

/// Appends the record of `grant`, its key bytes taken from `payload` where the record starts.
fn push_grant(
    decoder: &'static str,
    bytes: &mut Vec<u8>,
    grant: &ReceivedWriteGrant,
    payload: &[u8],
) {
    let record = payload.get(bytes.len()..).unwrap_or_default();
    bytes.extend_from_slice(&grant_record_of(decoder, grant, record));
}

/// An envelope of version 1 with these entries, in the order given, by the envelope's own header
/// writer.
fn envelope(entries: &[(PayloadKind, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![ENVELOPE_VERSION];
    for (kind, body) in entries {
        let Ok(header) = entry_header(*kind, body.len()) else {
            harness_fault("a seed entry is refused by the header writer");
        };
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(body);
    }
    bytes
}

/// A batch body of one entry per `(account byte, network id)`, each naming the account of that
/// byte and a device key hash of `0x44`; the caller gives them in ascending order.
fn batch_body(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let Ok(count) = u16::try_from(entries.len()) else {
        harness_fault("a seed batch has too many entries");
    };
    let mut body = vec![BATCH_VERSION];
    body.extend_from_slice(&count.to_be_bytes());
    for (account, network_id) in entries {
        body.extend_from_slice(&[*account; 32]);
        body.extend_from_slice(&[0x44; 32]);
        body.extend_from_slice(&grant_record(network_id));
    }
    body
}

/// The id a seed text carries, and the id a seed acknowledgement names.
const SEED_ID: [u8; 16] = [0x6D; 16];
const SEED_ACK: [u8; 16] = [0x6E; 16];

/// The sender time a seed text carries, as the 8 bytes of its entry.
const SEED_TIME: [u8; 8] = 1_700_000_000_000_u64.to_be_bytes();

/// An entry written by hand: the kind byte, a 4-byte length and the body, with no check of any
/// rule, for the seeds whose body length the envelope's header writer would refuse.
fn raw_entry(kind: PayloadKind, body: &[u8]) -> Vec<u8> {
    let Ok(length) = u32::try_from(body.len()) else {
        harness_fault("a seed body is longer than a length field");
    };
    let mut bytes = vec![kind.as_byte()];
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

/// A text and its id, then `time_entries` written by hand, as the payload of a seed.
fn text_then(time_entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = envelope(&[
        (PayloadKind::Text, b"\x01hello"),
        (PayloadKind::MessageId, &SEED_ID),
    ]);
    for entry in time_entries {
        bytes.extend_from_slice(entry);
    }
    bytes
}

/// The seeds: a text, a grant, both from another account; one and two batch entries from an own
/// device; an acknowledgement alone and beside a text, from another account; then the refusals
/// of the sender time: a text with none, a time with no text, a time body of 7 and of 9 bytes, a
/// second time entry, a time beside an acknowledgement only.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let record = grant_record(b"public");
    vec![
        seed(
            0,
            &envelope(&[
                (PayloadKind::Text, b"\x01hello"),
                (PayloadKind::MessageId, &SEED_ID),
                (PayloadKind::SenderTime, &SEED_TIME),
            ]),
        ),
        seed(0, &envelope(&[(PayloadKind::WriteGrant, &record)])),
        seed(
            0,
            &envelope(&[
                (PayloadKind::Text, b"\x01hello"),
                (PayloadKind::WriteGrant, &record),
                (PayloadKind::MessageId, &SEED_ID),
                (PayloadKind::SenderTime, &SEED_TIME),
            ]),
        ),
        seed(
            1,
            &envelope(&[(
                PayloadKind::OwnGrantBatch,
                &batch_body(&[(0x21, b"public")]),
            )]),
        ),
        seed(
            1,
            &envelope(&[(
                PayloadKind::OwnGrantBatch,
                &batch_body(&[(0x21, b"private"), (0x22, b"public")]),
            )]),
        ),
        seed(0, &envelope(&[(PayloadKind::DeliveryAck, &SEED_ACK)])),
        seed(
            0,
            &envelope(&[
                (PayloadKind::Text, b"\x01hello"),
                (PayloadKind::MessageId, &SEED_ID),
                (PayloadKind::DeliveryAck, &SEED_ACK),
                (PayloadKind::SenderTime, &SEED_TIME),
            ]),
        ),
        // The largest payload of a plain ratchet message, which the padding refuses before any seal.
        over_cap_seed(0, MAX_RATCHET_PAYLOAD_BYTES),
        seed(
            0,
            &envelope(&[
                (PayloadKind::Text, b"\x01hello"),
                (PayloadKind::MessageId, &SEED_ID),
            ]),
        ),
        seed(0, &envelope(&[(PayloadKind::SenderTime, &SEED_TIME)])),
        seed(
            0,
            &text_then(&[raw_entry(PayloadKind::SenderTime, &SEED_TIME[..7])]),
        ),
        seed(
            0,
            &text_then(&[raw_entry(
                PayloadKind::SenderTime,
                &[SEED_TIME.as_slice(), &[0]].concat(),
            )]),
        ),
        seed(
            0,
            &text_then(&[
                raw_entry(PayloadKind::SenderTime, &SEED_TIME),
                raw_entry(PayloadKind::SenderTime, &SEED_TIME),
            ]),
        ),
        seed(
            0,
            &envelope(&[
                (PayloadKind::DeliveryAck, &SEED_ACK),
                (PayloadKind::SenderTime, &SEED_TIME),
            ]),
        ),
    ]
}
