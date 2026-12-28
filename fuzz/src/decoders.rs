// SPDX-License-Identifier: AGPL-3.0-only
//! The decoder targets: one per family of decoders of network or other-device input
//! (`docs/security/fuzzing.md`, "Decoder targets").
//!
//! Byte 0 of an input picks the decoder of the family (modulo the number of decoders), the rest is
//! the input that decoder reads. Each decoder must keep the oracles below that apply to it; the
//! families `yamux_frames` and `tls_certificate` hold oracles of their own instead (C7 to C11, in
//! their modules), `blocks_wire` holds one beside them (C12, in its module), and a certificate has
//! more than one accepted encoding, so C1 does not hold there. A decoder must
//! - never panic, on any input (any panic aborts under libFuzzer and writes the artifact);
//! - re-encode an input it accepts to the same bytes with the product's own encoder (oracle C1):
//!   one value, one encoding;
//! - read no more of a stream than the largest message its family may read, by the cap of the
//!   first byte where the codec's caps are public, and one byte more (oracle C2), and hand back
//!   every byte of a read budget once the value it read is dropped (oracle C3);
//! - keep the rules its decoder states between the decoders of one family (oracle C4), and accept
//!   no message nobody could have made (oracle C5).
//!
//! Each of the oracles C1 to C5 is one function of this module ([`same_bytes`], [`check_read_bound`],
//! [`check_budget_returned`] and [`check_over_budget_read`], [`check_agreement`] and
//! [`disagreement`], [`check_not_opened`]), so its control in `fuzz/tests/decoders.rs` tests the
//! code every family runs.
//!
//! A breached oracle panics with its class and name in the message ([`crate::breach`]); the message
//! names decoders, lengths and offsets, never input bytes. No value here is secret: the inputs are
//! fuzzer bytes, and the keys the session target and the session pairs of the payload target draw
//! are drawn for the harness and never leave it.
//!
//! The `run` of each family returns which decoder ran and whether it accepted the input, so the
//! tests of `fuzz/tests/decoders.rs` can show that every decoder accepts some seed (an oracle that
//! never sees an accepted input proves nothing) and refuses some input.

use std::future::Future;
use std::pin::pin;
use std::sync::OnceLock;
use std::task::{Context, Poll, Waker};

use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_proto::identity_records::IDENTITY_PQ_PUBLIC_KEY_BYTES;

use crate::breach::{Breach, harness_fault};

pub mod blocks_wire;
pub mod contact_card;
pub mod directory_wire;
pub mod grants_and_proofs;
pub mod identity_records;
pub mod linking;
pub mod mailbox_wire;
pub mod message_layers;
pub mod notify_wire;
pub mod opened_payload;
pub mod session_message;
pub mod tls_certificate;
pub mod webp_image;
pub mod yamux_frames;

/// What one input did: the decoder byte 0 picked, and whether it accepted the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// The name of the decoder, as in the `DECODERS` list of its family.
    pub decoder: &'static str,
    /// Whether the decoder accepted the input (and every oracle held).
    pub accepted: bool,
}

/// The decoder of `decoders` that `selector` picks, and its index.
#[must_use]
pub fn pick(selector: u8, decoders: &[&'static str]) -> (usize, &'static str) {
    let index = usize::from(selector) % decoders.len();
    (index, decoders[index])
}

/// The seed of decoder `index`: its selector byte, then `input`.
#[must_use]
pub fn seed(index: usize, input: &[u8]) -> Vec<u8> {
    let Ok(selector) = u8::try_from(index) else {
        harness_fault("a family has more than 256 decoders");
    };
    [&[selector], input].concat()
}

/// The longest seed a family takes: a cap above it is fuzzed below its bound only (the response cap
/// of `/pigeon/mailbox/1`, the original images).
pub const MAX_SEED_BYTES: usize = 1 << 20;

/// The seed of decoder `index` of `cap + 1` zero bytes, the first length the decoder must refuse by
/// its cap. libFuzzer generates no input longer than its longest seed when no `-max_len` is given
/// (`tools/dev/fuzz/checks.sh` gives none), so without this seed the cap is never reached nor passed.
#[must_use]
pub fn over_cap_seed(index: usize, cap: usize) -> Vec<u8> {
    if cap >= MAX_SEED_BYTES {
        harness_fault("a cap at or above the longest seed a family takes");
    }
    seed(index, &vec![0; cap + 1])
}

/// Oracle C1: `encoded`, the product's encoding of what `decoder` read from `input`, is `input`.
///
/// # Panics
///
/// With a HIGH breach when the two differ.
pub fn same_bytes(decoder: &'static str, encoded: &[u8], input: &[u8]) {
    if encoded == input {
        return;
    }
    let offset = encoded
        .iter()
        .zip(input)
        .position(|(left, right)| left != right)
        .unwrap_or(encoded.len().min(input.len()));
    Breach::high(
        "C1",
        format!(
            "{decoder} accepted {} bytes that re-encode to {} bytes, \
             first difference at offset {offset}",
            input.len(),
            encoded.len()
        ),
    )
    .raise();
}

/// Oracle C2: a codec that read `consumed` bytes of a stream stayed within `bound`, the largest
/// message it may read and the one byte more that lets the decoder refuse a longer one.
///
/// # Panics
///
/// With a HIGH breach when `consumed` is over `bound`.
pub fn check_read_bound(decoder: &'static str, consumed: u64, bound: u64) {
    if consumed > bound {
        breach(
            "C2",
            decoder,
            &format!("the codec read {consumed} bytes, over its bound of {bound}"),
        );
    }
}

/// Oracle C3, first half: a node codec whose read budget held `capacity` bytes has them all free
/// again (`free`) once the request it read is dropped.
///
/// # Panics
///
/// With a HIGH breach when `free` is not `capacity`.
pub fn check_budget_returned(decoder: &'static str, free: u64, capacity: u64) {
    if free != capacity {
        breach(
            "C3",
            decoder,
            &format!(
                "the read budget has {free} of {capacity} bytes free once the request was dropped"
            ),
        );
    }
}

/// Oracle C3, second half: a node codec that answered a request over its budget read only its first
/// byte, the byte that names the request and its cap.
///
/// # Panics
///
/// With a HIGH breach when `consumed` is not 1.
pub fn check_over_budget_read(decoder: &'static str, consumed: u64) {
    if consumed != 1 {
        breach(
            "C3",
            decoder,
            &format!("a request over the budget was read for {consumed} bytes, not its first byte"),
        );
    }
}

/// Oracle C4: two decoders of one family agree on one input; `what` says how they would disagree.
///
/// # Panics
///
/// With a HIGH breach when `agree` is false.
pub fn check_agreement(decoder: &'static str, agree: bool, what: &str) {
    if !agree {
        disagreement(decoder, what);
    }
}

/// Raises the HIGH breach of oracle C4: two decoders of one family disagree, as `what` says.
///
/// # Panics
///
/// Always.
pub fn disagreement(decoder: &'static str, what: &str) -> ! {
    breach("C4", decoder, what)
}

/// Oracle C5: no input opened a message nobody made.
///
/// # Panics
///
/// With a HIGH breach when `opened` is true.
pub fn check_not_opened(decoder: &'static str, opened: bool) {
    if opened {
        breach("C5", decoder, "a message nobody made was opened");
    }
}

/// Raises a HIGH breach of `oracle` by `decoder`.
///
/// # Panics
///
/// Always.
pub fn breach(oracle: &'static str, decoder: &'static str, what: &str) -> ! {
    Breach::high(oracle, format!("{decoder}: {what}")).raise()
}

/// Runs `future` to its end. Every future here reads an in-memory stream, which never waits, so one
/// poll ends it; a pending future is a harness fault, never a finding.
///
/// # Panics
///
/// When the future does not end on its first poll.
pub fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => {
            harness_fault("a read over an in-memory stream did not end on its first poll")
        }
    }
}

/// The serialized X25519 base point (`u = 9`, type byte `0x05`): a canonical public key of the
/// prime-order subgroup, the key of the seeds and of the claimed senders. Public, nobody's key.
#[must_use]
pub fn base_point() -> [u8; 33] {
    let mut key = [0; 33];
    key[0] = 0x05;
    key[1] = 9;
    key
}

/// The fixed public post-quantum key of [`fixed_account`]: the product reads any 2 592 bytes, and
/// the account commits to them. Public, nobody's key.
#[must_use]
pub fn fixed_pq_key() -> Box<[u8; IDENTITY_PQ_PUBLIC_KEY_BYTES]> {
    Box::new([0x71; IDENTITY_PQ_PUBLIC_KEY_BYTES])
}

/// The account of the base-point identity key with [`fixed_pq_key`]: the sender of a fuzzed
/// provisioning payload, the account of the seed contact cards and of the seed handle records.
/// `None` only when the product refuses those keys, a harness fault the seed tests show.
#[must_use]
pub fn fixed_account() -> Option<&'static AccountId> {
    static ACCOUNT: OnceLock<Option<AccountId>> = OnceLock::new();
    ACCOUNT
        .get_or_init(|| {
            let identity = IdentityPublicKey::from_serialized(&base_point()).ok()?;
            let pq = IdentityPqPublicKey::from_bytes(&fixed_pq_key()[..]).ok()?;
            Some(AccountId::of(&identity, &IdentityPqKeyHash::of(&pq)))
        })
        .as_ref()
}
