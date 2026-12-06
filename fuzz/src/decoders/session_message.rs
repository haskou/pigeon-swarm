// SPDX-License-Identifier: AGPL-3.0-only
//! Family F9, session messages: the framing of `pigeon-crypto` and the libsignal readers of a
//! `PreKeySignalMessage` and a `SignalMessage`, reached through the one public entry that needs no
//! account, the provisioning a new device opens with its temporary identity
//! (`session::linking::responder::UnboundProvisioning::open`). The first-message open and
//! `Session::decrypt` take the same size cap and the same `framing::unframe` before libsignal.
//!
//! The temporary identity is a real one, drawn once by `pigeon-crypto`'s own generator for the
//! process; no sender exists who holds a session with it, so every input must be refused (oracle
//! C5): an input that opens would be a provisioning nobody made.

use std::sync::Arc;

use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;
use pigeon_crypto::session::MAX_CIPHERTEXT_BYTES;
use pigeon_crypto::session::linking::responder::UnboundProvisioning;
use pigeon_platform::clock::SystemClock;

use super::{Verdict, base_point, check_not_opened, over_cap_seed, pick, seed};
use crate::breach::harness_fault;

/// The decoders, in selector order.
pub const DECODERS: [&str; 1] =
    ["session::linking::responder::UnboundProvisioning::open (framing, libsignal messages)"];

/// The framing tags of `pigeon-crypto` (`framing`): libsignal's message type numbers.
const TAG_SIGNAL_MESSAGE: u8 = 2;
const TAG_PREKEY_MESSAGE: u8 = 3;
/// The version byte of a libsignal message of version 4 (high and low nibble).
const MESSAGE_VERSION: u8 = 0x44;

/// The receiver and the claimed sender of every input.
struct Parties {
    receiver: TemporaryIdentity,
    sender: IdentityPublicKey,
    clock: Arc<dyn Clock>,
}

thread_local! {
    static PARTIES: Parties = parties();
}

fn parties() -> Parties {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let Ok(receiver) = TemporaryIdentity::generate(clock.as_ref()) else {
        harness_fault("the temporary identity cannot be drawn");
    };
    let Ok(sender) = IdentityPublicKey::from_serialized(&base_point()) else {
        harness_fault("the base point is not a canonical identity key");
    };
    Parties {
        receiver,
        sender,
        clock,
    }
}

/// Opens the input as a provisioning; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (_, decoder) = pick(selector, &DECODERS);
    let Ok(device) = DeviceId::new(1) else {
        harness_fault("device id 1 is refused");
    };
    let opened = PARTIES.with(|parties| {
        UnboundProvisioning::open(
            &parties.receiver,
            &parties.sender,
            &ClaimedPqKeyHash::from_bytes([0; 32]),
            device,
            input,
            Arc::clone(&parties.clock),
        )
        .is_ok()
    });
    check_not_opened(decoder, opened);
    Some(Verdict {
        decoder,
        accepted: false,
    })
}

/// One protobuf field of wire type 2 (bytes) or 0 (varint).
fn bytes_field(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    prost::encoding::encode_key(field, prost::encoding::WireType::LengthDelimited, out);
    prost::encoding::encode_varint(value.len() as u64, out);
    out.extend_from_slice(value);
}

fn varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    prost::encoding::encode_key(field, prost::encoding::WireType::Varint, out);
    prost::encoding::encode_varint(value, out);
}

/// A `SignalMessage` of version 4 in libsignal's layout: the version byte, the protobuf body
/// (ratchet key, counter, previous counter, ciphertext) and an 8-byte MAC.
fn signal_message() -> Vec<u8> {
    let mut body = Vec::new();
    bytes_field(&mut body, 1, &base_point());
    varint_field(&mut body, 2, 1);
    varint_field(&mut body, 3, 0);
    bytes_field(&mut body, 4, &[0x71; 48]);
    let mut message = vec![MESSAGE_VERSION];
    message.extend_from_slice(&body);
    message.extend_from_slice(&[0x72; 8]);
    message
}

/// A `PreKeySignalMessage` of version 4 in libsignal's layout: the version byte and the protobuf
/// body (prekey ids, base key, identity key, the inner message, registration id, Kyber prekey id
/// and ciphertext).
fn prekey_message() -> Vec<u8> {
    let mut body = Vec::new();
    varint_field(&mut body, 1, 1);
    bytes_field(&mut body, 2, &base_point());
    bytes_field(&mut body, 3, &base_point());
    bytes_field(&mut body, 4, &signal_message());
    varint_field(&mut body, 5, 7);
    varint_field(&mut body, 6, 1);
    varint_field(&mut body, 7, 2);
    bytes_field(&mut body, 8, &[0x73; 1568]);
    let mut message = vec![MESSAGE_VERSION];
    message.extend_from_slice(&body);
    message
}

/// The seeds: each framed message shape.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let framed = |tag: u8, message: Vec<u8>| [vec![tag], message].concat();
    vec![
        seed(0, &framed(TAG_PREKEY_MESSAGE, prekey_message())),
        seed(0, &framed(TAG_SIGNAL_MESSAGE, signal_message())),
        // The cap of a session ciphertext, checked before any parse.
        over_cap_seed(0, MAX_CIPHERTEXT_BYTES),
    ]
}
