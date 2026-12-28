// SPDX-License-Identifier: AGPL-3.0-only
//! The randomness of this crate (ADR 0013). The three constructions (C3 the
//! aborting draw path, C2 the health check, C1 the hedged derivation) live in
//! `pigeon_crypto_primitives::random`, the only crate that names the
//! operating-system generator and the HKDF types. This module re-exports the
//! draw functions and the domain enum that the rest of the crate uses (the
//! hedged callers import `pigeon_crypto_primitives::random::hedge` themselves),
//! and holds the children that are not a hedged derivation: the challenge nonce,
//! `history_row_id`, `message_id`, `padding_fresh`, `uniform` and the
//! `process_context` of rows 3, 9, 20, 26, 27, 32 to 36 and 46.
//!
//! Public: [`check_generator`] and [`node_challenge_nonce`] (row 12). Details:
//! ADR 0013 section 3.9, `random.rs`.

use pigeon_crypto_primitives::random as primitive;
use pigeon_node_charter::NodeCharter;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

use crate::clock::Clock;
use crate::error::CryptoError;
use crate::node_keys::NodeHedgeKey;
use process_context::{Counted, PROCESS, ProcessState};

pub mod history_row_id;
pub mod message_id;
pub mod padding_fresh;
pub(crate) mod process_context;
pub mod uniform;

pub(crate) use primitive::hedge::HedgeDomain;
pub(crate) use primitive::{AbortingRng, BLOCK_LEN, fill, nonzero_block};

/// Runs the start-up health check of ADR 0013 section 3.7 now (it also runs by
/// itself before the first draw). Binaries call it first thing at start, so a
/// broken generator stops them before any network or storage work.
///
/// Returns only if the generator passed; otherwise the process aborts (on the
/// web: the call traps and the Worker host terminates the Worker). Repeated
/// calls after a pass return at once.
pub fn check_generator() {
    primitive::check_generator();
}

const _: () = assert!(CHALLENGE_NONCE_BYTES == 32);

/// A node challenge nonce, 32 bytes (ADR 0013 row 12; spec section 4.5): the
/// value a node sends in a Read or Register challenge. Not a secret, so it is a
/// plain array; it is only a freshness value, and no public-key primitive is
/// involved.
///
/// Hedged with `hedge_key` (`S = NHK`, no `X`) over the process context, the
/// start time read from `clock` once and a counter of this row, so the nonce is
/// unpredictable when the generator or the node secret is good (section 3.2).
/// `R` comes from the aborting path of section 3.6: a generator failure aborts
/// the process. Only a crate that can mint a [`NodeCharter`] can call it:
/// `pigeon-node` and the tests of this crate (ADR 0004 section 3).
///
/// # Errors
///
/// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 on the
/// first value of the process, [`CryptoError::Internal`] when the start time
/// does not fit 64 bits. No nonce is made and no byte is carried; the caller
/// issues no challenge, and nothing falls back to the generator alone.
pub fn node_challenge_nonce(
    _charter: &NodeCharter,
    hedge_key: &NodeHedgeKey,
    clock: &dyn Clock,
) -> Result<[u8; CHALLENGE_NONCE_BYTES], CryptoError> {
    challenge_nonce_in(&PROCESS, hedge_key, clock)
}

/// [`node_challenge_nonce`] over the given process state: the one place that
/// takes the context of row 12 and derives with it.
fn challenge_nonce_in(
    state: &ProcessState,
    hedge_key: &NodeHedgeKey,
    clock: &dyn Clock,
) -> Result<[u8; CHALLENGE_NONCE_BYTES], CryptoError> {
    let context = state.next_context(Counted::ChallengeNonce, clock)?;
    Ok(hedge_key.challenge_nonce(&context.to_bytes()))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use pigeon_crypto_primitives::local_protection::RootKey as PrimitiveRootKey;
    use pigeon_crypto_primitives::random::hedge::{ShapeError, derive_pieces_with};
    use pigeon_platform::locked_memory::LockedBytes;

    use super::*;
    use crate::clock::tests::FixedClock;
    use crate::node_keys::{
        NodeInstance, NodeSecret, OperatorKey, open_node_secret, seal_new_node_secret,
    };

    /// Runs `body` with every hedged draw of this process using `r`.
    pub(crate) fn with_planted_r<T>(r: [u8; 32], body: impl FnOnce() -> T) -> T {
        let mut body = Some(body);
        let mut result = None;
        primitive::hedge::with_planted_r(r, &mut || result = body.take().map(|run| run()));
        result.expect("the body ran once")
    }

    /// A node secret of the tests: a new one, sealed under a key of `operator_byte`
    /// and opened again through the real functions (its only producer).
    pub(crate) fn node_secret_of(operator_byte: u8) -> NodeSecret {
        let charter = NodeCharter::mint();
        let mut block = LockedBytes::<32>::zeroed();
        block.bytes_mut().fill(operator_byte);
        let key = OperatorKey::from_file_block(&charter, block).expect("a non-zero key");
        let clock = FixedClock(UNIX_EPOCH + Duration::from_millis(1));
        let sealed = seal_new_node_secret(&charter, &key, &NodeInstance::Public, &clock)
            .expect("a new node secret is sealed");
        open_node_secret(&charter, &key, &NodeInstance::Public, sealed.as_bytes())
            .expect("the node secret opens")
    }

    /// The node hedge key of [`node_secret_of`].
    pub(crate) fn node_hedge_key_of(operator_byte: u8) -> NodeHedgeKey {
        NodeHedgeKey::derive(&NodeCharter::mint(), &node_secret_of(operator_byte))
    }

    /// The deterministic derivation of a hedged row, for the row tests in other
    /// modules: `S = hedge_key`, the given `X` and context (an AAD without its
    /// prefix).
    pub(crate) fn derive_with<const L: usize>(
        r: &[u8; 32],
        domain: HedgeDomain,
        hedge_key: &[u8; 32],
        extra: &[u8],
        context: &[&[u8]],
    ) -> [u8; L] {
        let hedge_key = primitive::hedge::HedgeKey::from_test_bytes(*hedge_key);
        let mut output = [0_u8; L];
        primitive::hedge::derive_with(r, domain, &hedge_key, extra, context, &mut output)
            .expect("the shape of the row");
        output
    }

    /// The root key of row 3 for a given `R`: `S` = the seed bytes, no `X`,
    /// `context` = the 16 bytes of the process context.
    pub(crate) fn root_key_with(r: &[u8; 32], seed: &[u8; 64], context: &[u8; 16]) -> [u8; 32] {
        let root_key = with_planted_r(*r, || PrimitiveRootKey::generate_hedged(seed, context));
        *root_key.test_bytes()
    }

    /// The deterministic derivation of a row whose `X` is a variable plaintext.
    pub(crate) fn derive_pieces_of<const L: usize>(
        r: &[u8; 32],
        domain: HedgeDomain,
        hedge_key: &[u8; 32],
        extra_pieces: &[&[u8]],
        context: &[&[u8]],
    ) -> Result<[u8; L], ShapeError> {
        let hedge_key = primitive::hedge::HedgeKey::from_test_bytes(*hedge_key);
        let mut output = [0_u8; L];
        derive_pieces_with(r, domain, &hedge_key, extra_pieces, context, &mut output)?;
        Ok(output)
    }

    pub(crate) fn unhex<const N: usize>(text: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("length")
    }

    /// Bytes `start, start + 1, ..` (the vector inputs of `tests/vectors/hedge_kat.txt`).
    pub(crate) fn counting<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|index| start.wrapping_add(u8::try_from(index).expect("small")))
    }

    /// A row of `tests/vectors/hedge_kat.txt`, computed by OpenSSL 3.6
    /// (`hedge_kat_openssl.sh`), outside the `hkdf` crate (ADR 0013 rule 3.8.2).
    pub(crate) fn kat<const N: usize>(key: &str) -> [u8; N] {
        let text = include_str!("../tests/vectors/hedge_kat.txt");
        let prefix = format!("{key} = ");
        let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
        let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
        assert!(rows.next().is_none(), "row {key} twice");
        unhex(value)
    }

    /// The generator check is the one of the primitive layer and returns on a
    /// healthy system, however often it is called.
    #[test]
    fn the_generator_check_returns_when_the_generator_is_healthy() {
        check_generator();
        check_generator();
    }
}

#[cfg(test)]
mod challenge_nonce_tests;
