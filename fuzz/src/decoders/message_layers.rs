// SPDX-License-Identifier: AGPL-3.0-only
//! Family F4, the layers of a message: the clear envelope a node stores and the inbox reads first,
//! then, inside the decrypted plaintext a contact chose, the padding, the first-message frame and
//! the versioned payload envelope (ADR 0011 section 2.6, ADR 0012 row V21).
//!
//! The plain ratchet padding carries fresh bytes that no reader looks at (`pigeon-core`, module
//! `padding`): its re-encode takes them from the input, so one payload has one padded encoding up
//! to those bytes, which is the rule that module states.

use pigeon_core::envelope::{ENVELOPE_HEADER_BYTES, Envelope};
use pigeon_core::frame::{self, FrameLayout};
use pigeon_core::padding::{
    RATCHET_HEADER_BYTES, SESSION_START_HEADER_BYTES, pad_ratchet, pad_session_start,
    ratchet_header, ratchet_intro_padded_size, unpad_ratchet, unpad_ratchet_intro,
    unpad_session_start,
};
use pigeon_crypto::session::MAX_CIPHERTEXT_BYTES;
use pigeon_crypto::session::binding::SessionBinding;
use pigeon_proto::payload_envelope::{
    ENVELOPE_VERSION, EnvelopeLayout, PayloadKind, TEXT_BODY_VERSION, check_plan, entry_header,
};

use super::{
    Verdict, base_point, breach, check_agreement, disagreement, over_cap_seed, pick, same_bytes,
    seed,
};

/// The decoders, in selector order.
pub const DECODERS: [&str; 6] = [
    "envelope::Envelope::decode",
    "padding::unpad_ratchet",
    "padding::unpad_ratchet_intro",
    "padding::unpad_session_start",
    "frame::FrameLayout::locate and frame::binding",
    "payload_envelope::EnvelopeLayout::locate",
];

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => envelope(decoder, input),
        1 => ratchet(decoder, input),
        2 => ratchet_intro(decoder, input),
        3 => session_start(decoder, input),
        4 => first_message_frame(decoder, input),
        _ => payload_envelope(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

fn envelope(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(envelope) = Envelope::decode(input) else {
        return false;
    };
    same_bytes(decoder, &envelope.encode(), input);
    true
}

/// The fresh bytes of `input` copied into `rebuilt`, the product padding of the same payload.
fn with_fresh_bytes_of(decoder: &'static str, mut rebuilt: Vec<u8>, input: &[u8]) -> Vec<u8> {
    let (Some(fresh), Some(target)) = (
        input.get(SESSION_START_HEADER_BYTES..RATCHET_HEADER_BYTES),
        rebuilt.get_mut(SESSION_START_HEADER_BYTES..RATCHET_HEADER_BYTES),
    ) else {
        breach(
            "C1",
            decoder,
            "an accepted plaintext is shorter than its header",
        );
    };
    target.copy_from_slice(fresh);
    rebuilt
}

fn ratchet(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(payload) = unpad_ratchet(input) else {
        return false;
    };
    let Ok(rebuilt) = pad_ratchet(payload) else {
        breach("C1", decoder, "an accepted payload does not pad again");
    };
    same_bytes(
        decoder,
        &with_fresh_bytes_of(decoder, rebuilt, input),
        input,
    );
    true
}

fn ratchet_intro(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(payload) = unpad_ratchet_intro(input) else {
        return false;
    };
    let (Ok(size), Ok(header)) = (
        ratchet_intro_padded_size(payload.len()),
        ratchet_header(payload.len()),
    ) else {
        breach("C1", decoder, "an accepted payload does not pad again");
    };
    let mut rebuilt = header.to_vec();
    rebuilt.extend_from_slice(payload);
    rebuilt.resize(size, 0);
    same_bytes(
        decoder,
        &with_fresh_bytes_of(decoder, rebuilt, input),
        input,
    );
    true
}

fn session_start(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(frame) = unpad_session_start(input) else {
        return false;
    };
    let Ok(rebuilt) = pad_session_start(frame) else {
        breach("C1", decoder, "an accepted frame does not pad again");
    };
    same_bytes(decoder, &rebuilt, input);
    true
}

/// A located frame always has its binding (the locator checked the fixed field), and the product
/// writer of the frame gives the input back from the located parts.
fn first_message_frame(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(layout) = FrameLayout::locate(input) else {
        return false;
    };
    let Ok(binding) = frame::binding(input) else {
        disagreement(decoder, "a located frame has no binding");
    };
    let Ok(rebuilt) = frame::encode(
        &binding,
        layout.identity_doc(input),
        layout.device_list(input),
        layout.payload(input),
    ) else {
        breach("C1", decoder, "a located frame does not encode again");
    };
    same_bytes(decoder, &rebuilt, input);
    true
}

/// The envelope is written again the way a sender writes it: the version byte, then the header and
/// the body of each entry in ascending kind order; the plan check gives the same length.
fn payload_envelope(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(layout) = EnvelopeLayout::locate(input) else {
        return false;
    };
    let mut rebuilt = vec![ENVELOPE_VERSION];
    let mut plan = Vec::new();
    for kind in PayloadKind::ALL {
        let Some(body) = layout.body(kind, input) else {
            continue;
        };
        let Ok(header) = entry_header(kind, body.len()) else {
            breach("C1", decoder, "a located body has no header");
        };
        rebuilt.extend_from_slice(&header);
        rebuilt.extend_from_slice(body);
        plan.push((kind, body.len()));
    }
    check_agreement(
        decoder,
        check_plan(&plan) == Ok(input.len()),
        "the plan of a located envelope does not give its length",
    );
    same_bytes(decoder, &rebuilt, input);
    true
}

fn payload_envelope_bytes() -> Vec<u8> {
    let mut bytes = vec![ENVELOPE_VERSION];
    let text = b"hello, pigeon";
    if let Ok(header) = entry_header(PayloadKind::Text, 1 + text.len()) {
        bytes.extend_from_slice(&header);
        bytes.push(TEXT_BODY_VERSION);
        bytes.extend_from_slice(text);
    }
    bytes
}

fn frame_bytes() -> Option<Vec<u8>> {
    let binding = SessionBinding::from_bytes(&[0x61; 64]).ok()?;
    frame::encode(
        &binding,
        &[0x62; 40],
        &[0x63; 48],
        &payload_envelope_bytes(),
    )
    .ok()
    .map(|frame| frame.to_vec())
}

/// The seeds of the family: an envelope, each padding of a payload envelope, a frame and a
/// payload envelope.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut envelope = vec![2];
    envelope.extend_from_slice(&base_point());
    envelope.extend_from_slice(&[0x41; 32]);
    envelope.push(1);
    envelope.extend_from_slice(&[0x42; 120]);
    let payload = payload_envelope_bytes();
    let mut seeds = vec![seed(0, &envelope), seed(5, &payload)];
    if let Ok(padded) = pad_ratchet(&payload) {
        seeds.push(seed(1, &padded));
    }
    if let (Ok(size), Ok(header)) = (
        ratchet_intro_padded_size(payload.len()),
        ratchet_header(payload.len()),
    ) {
        let mut padded = header.to_vec();
        padded.extend_from_slice(&payload);
        padded.resize(size, 0);
        seeds.push(seed(2, &padded));
    }
    if let Some(frame) = frame_bytes() {
        if let Ok(padded) = pad_session_start(&frame) {
            seeds.push(seed(3, &padded));
        }
        seeds.push(seed(4, &frame));
    }
    // The largest cap of the family: an envelope with the largest session ciphertext.
    seeds.push(over_cap_seed(
        0,
        ENVELOPE_HEADER_BYTES + MAX_CIPHERTEXT_BYTES,
    ));
    seeds
}
