// SPDX-License-Identifier: AGPL-3.0-only
//! Family F13, `/pigeon/mailbox-notify/1` and `/pigeon/intro-notify/1` (ADR 0036 rules 3 to 5): the
//! two fixed subscribe layouts of `pigeon-proto`, the subscribe reader of `pigeon-net` that takes the
//! length from the protocol id, the order of the one-byte frames on both ends, and the time rules of
//! the node's frames.
//!
//! The frame decoders accept a conversation: a run of bytes that each answer exactly one frame, so
//! their accepted input is a whole stream and not one frame. The last decoder runs a script of time
//! and answers through `NodeFrames::step` and accepts only a stream that the answer limit ended.

use std::time::{Duration, Instant};

use libp2p::futures::io::Cursor;
use pigeon_net::notify::{FrameLimits, NodeFrames, NodeStep, read_subscribe};
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::notify::{
    ANSWER_SECONDS, ClientExchange, INTRO_NOTIFY_SUBSCRIBE_BYTES, IntroNotifySubscribe,
    MAILBOX_NOTIFY_SUBSCRIBE_BYTES, MailboxNotifySubscribe, NodeExchange, NodeFrame, NotifyKind,
    SubscribeStatus,
};

use super::{Verdict, breach, check_agreement, check_read_bound, pick, ready, same_bytes, seed};

/// The decoders, in selector order.
pub const DECODERS: [&str; 7] = [
    "notify::MailboxNotifySubscribe::from_array",
    "notify::IntroNotifySubscribe::from_array",
    "notify::read_subscribe (mailbox)",
    "notify::read_subscribe (intro)",
    "notify::NodeExchange over the bytes of the client",
    "notify::ClientExchange over the bytes of the node",
    "notify::NodeFrames::step over a script of time and answers",
];

/// The decoders whose accepted input can be the one byte `0x00`: a status or an answer is one byte
/// (ADR 0036 rule 4), so the one-byte refusal of the other families does not hold for them.
pub const ONE_BYTE_DECODERS: [&str; 2] = [DECODERS[4], DECODERS[5]];

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => mailbox_layout(decoder, input),
        1 => intro_layout(decoder, input),
        2 => subscribe_stream(decoder, input, NotifyKind::Mailbox),
        3 => subscribe_stream(decoder, input, NotifyKind::Intro),
        4 => client_bytes(decoder, input),
        5 => node_bytes(decoder, input),
        _ => time_script(decoder, input),
    };
    Some(Verdict { decoder, accepted })
}

fn mailbox_layout(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(exact) = input.try_into() else {
        return false;
    };
    let subscribe = MailboxNotifySubscribe::from_array(exact);
    same_bytes(decoder, &subscribe.encode(), input);
    true
}

fn intro_layout(decoder: &'static str, input: &[u8]) -> bool {
    let Ok(exact) = input.try_into() else {
        return false;
    };
    let subscribe = IntroNotifySubscribe::from_array(exact);
    same_bytes(decoder, &subscribe.encode(), input);
    true
}

/// The reader over a stream holding `input`: it takes the length of `kind` and no byte more, and it
/// accepts exactly the streams that hold that many bytes (oracles C2, C4 and C1).
fn subscribe_stream(decoder: &'static str, input: &[u8], kind: NotifyKind) -> bool {
    let length = match kind {
        NotifyKind::Mailbox => MAILBOX_NOTIFY_SUBSCRIBE_BYTES,
        NotifyKind::Intro => INTRO_NOTIFY_SUBSCRIBE_BYTES,
    };
    let mut stream = Cursor::new(input);
    let read = ready(read_subscribe(&mut stream, kind, std::future::pending()));
    check_read_bound(decoder, stream.position(), length as u64);
    check_agreement(
        decoder,
        read.is_ok() == (input.len() >= length),
        "the subscribe reader and the length of the protocol id disagree",
    );
    let Ok(subscribe) = read else {
        return false;
    };
    check_agreement(
        decoder,
        subscribe.kind() == kind,
        "the subscribe is of another protocol than the one read",
    );
    same_bytes(decoder, &subscribe.encode(), &input[..length]);
    true
}

/// The node writes the status and a frame after each answer, and `input` is what the client writes:
/// accepted when every byte answers the one frame in flight. The accepted bytes are the one encoding
/// of the answer, `0x00` each (oracle C1).
fn client_bytes(decoder: &'static str, input: &[u8]) -> bool {
    if input.is_empty() {
        return false;
    }
    let mut exchange = NodeExchange::new();
    if exchange.send_status(SubscribeStatus::Accepted).is_err() {
        breach("C4", decoder, "a new exchange refused its status");
    }
    for &byte in input {
        if exchange.read_client_byte(byte).is_err() {
            return false;
        }
        if exchange.send_frame(NodeFrame::Heartbeat).is_err() {
            breach("C4", decoder, "an answered frame did not free the next one");
        }
    }
    same_bytes(decoder, &vec![0; input.len()], input);
    true
}

/// `input` is what the node writes: the status, then frames. The client answers each, and the
/// stream is accepted when the status accepts it and every frame is one of the two. The bytes are
/// the one encoding of the status and of each frame (oracle C1).
fn node_bytes(decoder: &'static str, input: &[u8]) -> bool {
    let Some((&status_byte, frames)) = input.split_first() else {
        return false;
    };
    let mut exchange = ClientExchange::new();
    let Ok(status) = exchange.read_status(status_byte) else {
        return false;
    };
    let mut encoded = vec![status.to_byte()];
    if status != SubscribeStatus::Accepted {
        // A refused status ends the exchange; the node writes nothing after it.
        same_bytes(decoder, &encoded, &input[..1]);
        return frames.is_empty();
    }
    for &byte in frames {
        if exchange.write_alive().is_err() {
            breach("C4", decoder, "a frame that was read could not be answered");
        }
        let Ok(frame) = exchange.read_frame(byte) else {
            return false;
        };
        encoded.push(frame.to_byte());
    }
    same_bytes(decoder, &encoded, input);
    true
}

/// A script for a node's stream: byte `b` moves the clock on by `b & 0x3f` seconds, sets the notice
/// flag with bit 6 and, with bit 7, answers the frame in flight. After each byte the node takes its
/// step, and the oracles are: no frame is written while one is unanswered, a step that waits names
/// a later instant, and the answer limit ends the stream exactly when its time has come. Accepted
/// when the answer limit ended the stream.
fn time_script(decoder: &'static str, input: &[u8]) -> bool {
    let limit = Duration::from_secs(ANSWER_SECONDS);
    let start = Instant::now();
    let mut frames = NodeFrames::new(FrameLimits::protocol(), start);
    let mut unanswered = frames.send_status(SubscribeStatus::Accepted, start).is_ok();
    let mut written_at = start;
    let mut now = start;
    for &byte in input {
        now += Duration::from_secs(u64::from(byte & 0x3f));
        if byte & 0x80 != 0 && unanswered {
            if frames.read_client_byte(0x00).is_err() {
                breach(
                    "C4",
                    decoder,
                    "the answer to the frame in flight was refused",
                );
            }
            unanswered = false;
        }
        let Ok(step) = frames.step(now, byte & 0x40 != 0) else {
            breach("C4", decoder, "an open stream refused a step");
        };
        match step {
            NodeStep::Write { .. } => {
                check_agreement(
                    decoder,
                    !unanswered,
                    "a frame was written while one was unanswered",
                );
                unanswered = true;
                written_at = now;
            }
            NodeStep::WaitUntil(until) => {
                check_agreement(
                    decoder,
                    until > now,
                    "the node waits for an instant that is past",
                );
                check_agreement(
                    decoder,
                    !unanswered || now < written_at + limit,
                    "an unanswered frame outlived the answer limit",
                );
            }
            NodeStep::AnswerExpired => {
                check_agreement(
                    decoder,
                    unanswered && now >= written_at + limit,
                    "the answer limit ended a stream before its time",
                );
                return true;
            }
        }
    }
    false
}

/// The seeds of the family: each layout and conversation under the selector of every decoder that
/// reads it, and the two layouts one byte over.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mailbox = MailboxNotifySubscribe {
        mailbox_id: MailboxId::new([0x11; 32]),
        auth_proof: [0x33; 64],
    }
    .encode();
    let intro = IntroNotifySubscribe {
        account_id: [0x22; 32],
        device_id: 5,
        auth_proof: [0x33; 64],
    }
    .encode();
    let mut subscribe_then_more = mailbox.to_vec();
    subscribe_then_more.extend([0xee; 8]);
    vec![
        seed(0, &mailbox),
        seed(1, &intro),
        seed(2, &mailbox),
        seed(2, &subscribe_then_more),
        seed(3, &intro),
        seed(4, &[0x00, 0x00, 0x00]),
        seed(5, &[0x00, 0x01, 0x00, 0x00]),
        seed(5, &[0x01]),
        seed(5, &[0x02]),
        // 70 s with no answer: the answer limit ends the stream.
        seed(6, &[0x3f, 0x07]),
        // An answer, a notice, an answer and a heartbeat that is due, then silence.
        seed(6, &[0x81, 0x41, 0x9e, 0x3f, 0x3f]),
        // The two layouts one byte over, which they refuse.
        seed(0, &[&mailbox[..], &[0x00]].concat()),
        seed(1, &[&intro[..], &[0x00]].concat()),
    ]
}
