// SPDX-License-Identifier: AGPL-3.0-only
//! The randomness of this crate (ADR 0013). The three constructions (C3 the
//! aborting draw path, C2 the health check, C1 the hedged derivation) live in
//! `pigeon_crypto_primitives::random`, the only crate that names the
//! operating-system generator and the HKDF types. This module re-exports the
//! draw functions and the domain enum that the rest of the crate uses (the
//! hedged callers import `pigeon_crypto_primitives::random::hedge` themselves),
//! and holds the children that are not a hedged derivation: the challenge nonce, `message_id`, `padding_fresh`, `uniform` and
//! the `process_context` of rows 3, 9, 20, 26, 27, 32 to 34 and 36.
//!
//! Public: [`check_generator`] and [`node_challenge_nonce`] (row 12). Details:
//! ADR 0013 section 3.9, `random.rs`.

use pigeon_crypto_primitives::random as primitive;
use pigeon_node_charter::NodeCharter;
use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;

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

/// A node challenge nonce, 32 fresh bytes (ADR 0013 row 12; spec section 4.5):
/// the value a node sends in a Read or Register challenge. Not a secret, so it
/// is a plain array; it is only a freshness value, and no public-key primitive
/// is involved.
///
/// One draw per call through the aborting path of ADR 0013 section 3.6, with no
/// hedge until the persistent node secret exists (row 12; the hedge then goes
/// behind this same function). A generator failure aborts the process, so the call
/// always returns fresh bytes. Only a crate that can mint a [`NodeCharter`] can
/// call it: `pigeon-node` and the tests of this crate (ADR 0004 section 3).
#[must_use]
pub fn node_challenge_nonce(_charter: &NodeCharter) -> [u8; CHALLENGE_NONCE_BYTES] {
    let mut nonce = [0_u8; CHALLENGE_NONCE_BYTES];
    fill(&mut nonce);
    nonce
}

#[cfg(test)]
pub(crate) mod tests {
    use pigeon_crypto_primitives::local_protection::RootKey as PrimitiveRootKey;
    use pigeon_crypto_primitives::random::hedge::{ShapeError, derive_pieces_with};

    use super::*;

    /// Runs `body` with every hedged draw of this process using `r`.
    pub(crate) fn with_planted_r<T>(r: [u8; 32], body: impl FnOnce() -> T) -> T {
        let mut body = Some(body);
        let mut result = None;
        primitive::hedge::with_planted_r(r, &mut || result = body.take().map(|run| run()));
        result.expect("the body ran once")
    }

    /// The one call of [`node_challenge_nonce`] in this crate: every test goes
    /// through it with a charter minted here (ADR 0013 row 12).
    pub(crate) fn draw_challenge_nonce(out: &mut [u8; CHALLENGE_NONCE_BYTES]) {
        *out = super::node_challenge_nonce(&NodeCharter::mint());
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

    /// ADR 0013 row 12: each call draws again from the real generator, so two
    /// nonces differ and neither is all zero (a cached, fixed or skipped draw
    /// fails one of the three checks; two real 256-bit draws agree with a
    /// chance of 2^-256).
    #[test]
    fn a_challenge_nonce_is_drawn_fresh_on_every_call() {
        let mut first = [0_u8; CHALLENGE_NONCE_BYTES];
        let mut second = [0_u8; CHALLENGE_NONCE_BYTES];
        draw_challenge_nonce(&mut first);
        draw_challenge_nonce(&mut second);
        assert_ne!(first, second);
        for nonce in [first, second] {
            assert!(nonce.iter().any(|byte| *byte != 0));
            assert_ne!(nonce, [0xff_u8; CHALLENGE_NONCE_BYTES]);
        }
    }

    /// The generator check is the one of the primitive layer and returns on a
    /// healthy system, however often it is called.
    #[test]
    fn the_generator_check_returns_when_the_generator_is_healthy() {
        check_generator();
        check_generator();
    }
}
