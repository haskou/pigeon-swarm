// SPDX-License-Identifier: AGPL-3.0-only
//! The one way this crate draws randomness (ADR 0013).
//!
//! Three constructions, each a review item of ADR 0013 section 4:
//!
//! - **C3, the aborting draw path** (`fill`, `AbortingRng`): every draw
//!   reads the operating system's generator (`rand09::rngs::OsRng`, section
//!   3.1) per value, with no user-space state. A generator error is never
//!   retried or replaced: the process-wide poison flag is set, one fixed line
//!   is written to standard error with `write_all` (not `eprintln!`, which
//!   panics when standard error is closed and would unwind past the abort),
//!   and `std::process::abort()` ends the process, which `panic = "unwind"`
//!   cannot catch (section 3.6). On `wasm32` the abort is a trap that leaves
//!   the Worker alive, so every draw checks the poison flag **first** and traps
//!   again without drawing.
//! - **C2, the health check** (`health_check`): once per process, inside a
//!   `OnceLock` run by the first draw, two 32-byte blocks are read **below the
//!   gate** (straight from `OsRng`, so the initializer never re-enters the
//!   `OnceLock`) and refused if either is all zero or both are equal
//!   (section 3.7). Binaries also call [`check_generator`] at start.
//! - **C1, the hedged derivation** (`hedged`, and `hedged_pieces` for a row
//!   whose `X` is a variable-length plaintext given in pieces, which writes the
//!   `u32` BE length of `X` itself, section 3.2): for a value this crate derives
//!   while a device secret `S` exists,
//!   `OKM = HKDF-Expand(HKDF-Extract(salt = R, IKM = S ‖ X), domain ‖ 0x00 ‖ context, L)`
//!   with `R` 32 fresh bytes from the draw path (an all-zero `R` is refused):
//!   the output stays unpredictable if either `R` or `S` is good (section 3.2).
//!   `S ‖ X` is fed to HMAC piece by piece (`HkdfExtract::input_ikm`), so it is
//!   never concatenated into a buffer; `R` is in a zeroizing buffer and the PRK
//!   copy that `hkdf` returns is wiped at once. `hkdf`'s own stack residue is
//!   the one described in `crate::derive` (ADR 0001 rule 10).
//!
//! A value that a device makes many times (rows 3, 9, 20, 26 and 27) adds the
//! process context of `process_context` to `context`: the process start time
//! and a counter of its own domain, so a constant `R` still gives distinct
//! values inside one process and across restarts.
//!
//! Every other use of `OsRng` in non-test code is refused by
//! `tests/it/source_rules.rs` (ADR 0013 rule 3.8.1), and so is every library
//! function that picks its own generator (rule 3.8.6).
//!
//! The API is deliberately small: `fill`, `nonzero_block`, `AbortingRng`,
//! `hedged`, `hedged_pieces` and the registered domains below, plus the public
//! [`check_generator`] for binaries and the public [`node_challenge_nonce`]
//! (ADR 0013 row 12), the one draw `pigeon-node` makes.

use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_proto::challenge::CHALLENGE_NONCE_BYTES;
use rand09::{CryptoRng, RngCore, TryRngCore as _};
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};

pub mod padding_fresh;
pub(crate) mod process_context;
pub mod uniform;

/// ADR 0013 row 3: the root key, hedged with the seed and the process context
/// when a seed is in memory.
pub(crate) const ROOT_KEY_DOMAIN: &[u8] = b"pigeon.random.root-key.v1";
/// ADR 0013 row 4: the client hedge key `HK`, derived from the root key.
pub(crate) const HEDGE_KEY_DOMAIN: &[u8] = b"pigeon.random.hedge-key.v1";
/// ADR 0013 row 5: the Argon2 salt or the no-password HKDF salt of a wrap.
pub(crate) const WRAP_SALT_DOMAIN: &[u8] = b"pigeon.random.wrap-salt.v1";
/// ADR 0013 row 6: the AES-GCM nonce of a root-key wrap.
pub(crate) const WRAP_NONCE_DOMAIN: &[u8] = b"pigeon.random.wrap-nonce.v1";
/// ADR 0013 row 7: the `SQLCipher` database key.
pub(crate) const DATABASE_KEY_DOMAIN: &[u8] = b"pigeon.random.database-key.v1";
/// ADR 0013 row 8: the AES-GCM nonce of the wrapped database key.
pub(crate) const DATABASE_KEY_NONCE_DOMAIN: &[u8] = b"pigeon.random.database-key-nonce.v1";
/// ADR 0013 row 9: the device auth key of an unlocked profile.
pub(crate) const DEVICE_AUTH_KEY_DOMAIN: &[u8] = b"pigeon.random.device-auth-key.v1";
/// ADR 0013 row 20: the 32-byte value of the T1 kind `os-keychain` (ADR 0008
/// section 2.8 row `0x10`), drawn when the T1 tier is set up or a root key is
/// re-wrapped onto it, after the root key, so `HK` always exists, with the
/// process context of its own domain.
pub(crate) const OS_KEYCHAIN_VALUE_DOMAIN: &[u8] = b"pigeon.random.os-keychain-value.v1";
/// ADR 0013 row 23: the AES-GCM nonce of the wrapped device auth key.
pub(crate) const DEVICE_AUTH_KEY_NONCE_DOMAIN: &[u8] = b"pigeon.random.device-auth-key-nonce.v1";
/// ADR 0013 row 24: the AES-GCM nonce of the sealed private prekeys.
pub(crate) const PRIVATE_PREKEYS_NONCE_DOMAIN: &[u8] = b"pigeon.random.private-prekeys-nonce.v1";
/// ADR 0013 row 29: the AES-GCM nonce of the sealed seed.
pub(crate) const SEED_NONCE_DOMAIN: &[u8] = b"pigeon.random.seed-nonce.v1";
/// ADR 0013 row 28: the AES-GCM nonce of a sealed mailbox key `MK`.
pub(crate) const MAILBOX_KEY_NONCE_DOMAIN: &[u8] = b"pigeon.random.mailbox-key-nonce.v1";
/// ADR 0013 row 28: the AES-GCM nonce of a sealed mailbox write key `WK`.
pub(crate) const MAILBOX_WRITE_KEY_NONCE_DOMAIN: &[u8] =
    b"pigeon.random.mailbox-write-key-nonce.v1";
/// ADR 0013 row 30: the AES-GCM nonce of a sealed received write key.
pub(crate) const RECEIVED_WRITE_KEY_NONCE_DOMAIN: &[u8] =
    b"pigeon.random.received-write-key-nonce.v1";

/// Length of `R` (ADR 0013 section 3.2).
const R_LEN: usize = 32;
/// The largest hedged output (ADR 0013 section 3.2: `L ≤ 64`).
const MAX_OUTPUT_LEN: usize = 64;
/// Length of each health-check block (ADR 0013 section 3.7).
const HEALTH_BLOCK_LEN: usize = 32;
/// The one line written before the abort (ADR 0013 section 3.6): no bytes, no
/// error detail.
const FAILURE_MESSAGE: &[u8] = b"the operating-system random generator failed\n";

/// Set before every abort; tested first by every draw and by the health check,
/// so a trapped `wasm32` Worker never draws again (ADR 0013 section 3.6).
static POISONED: AtomicBool = AtomicBool::new(false);
/// The health check passed in this process (a failure never returns).
static HEALTHY: OnceLock<()> = OnceLock::new();

/// Why the generator was refused. Never carries bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The source returned an error.
    SourceError,
    /// A block (or `R`) is all zero.
    AllZero,
    /// The two health-check blocks are equal.
    Repeated,
}

/// A source of bytes, so the tests can plant broken generators. The product
/// has exactly one: [`OperatingSystem`].
trait EntropySource {
    /// Fills `buffer` completely, or fails.
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()>;
}

/// The operating system's generator through `getrandom` (ADR 0013 section 3.1).
struct OperatingSystem;

impl EntropySource for OperatingSystem {
    #[expect(
        clippy::disallowed_types,
        reason = "the one operating-system draw of this crate (ADR 0013 section 3.6); the type is written once, inside the body that the suppression-site digest pins"
    )]
    fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
        let mut draw = |mut source: rand09::rngs::OsRng| source.try_fill_bytes(buffer);
        draw(rand09::rngs::OsRng).map_err(|_| ())
    }
}

/// The failure of ADR 0013 section 3.6: poison, one fixed line, abort.
fn fail() -> ! {
    POISONED.store(true, Ordering::SeqCst);
    // The result is ignored on purpose: nothing may stand between a failed
    // generator and the abort (standard error may be closed, or absent on
    // wasm32).
    let _ignored = std::io::stderr().write_all(FAILURE_MESSAGE);
    std::process::abort()
}

/// Aborts (through [`fail`]) on any refusal.
fn enforce(result: Result<(), Refusal>) {
    if result.is_err() {
        fail();
    }
}

/// Whether every byte is zero, without branching on the bytes.
fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0_u8, |seen, byte| seen | byte) == 0
}

/// The health check of ADR 0013 section 3.7 over `source`: two 32-byte
/// blocks, refused if a draw fails, either is all zero, or they are equal.
/// The blocks are zeroized and never used for anything else.
fn health_check(source: &mut dyn EntropySource) -> Result<(), Refusal> {
    let mut first = Zeroizing::new([0_u8; HEALTH_BLOCK_LEN]);
    let mut second = Zeroizing::new([0_u8; HEALTH_BLOCK_LEN]);
    source
        .try_fill(&mut first[..])
        .and_then(|()| source.try_fill(&mut second[..]))
        .map_err(|()| Refusal::SourceError)?;
    if all_zero(&first[..]) || all_zero(&second[..]) {
        return Err(Refusal::AllZero);
    }
    if first[..] == second[..] {
        return Err(Refusal::Repeated);
    }
    Ok(())
}

/// The gate of every draw: the poison flag first, then the process's health
/// check (run once, below the gate).
fn pass_the_gate() {
    if POISONED.load(Ordering::SeqCst) {
        fail();
    }
    HEALTHY.get_or_init(|| enforce(health_check(&mut OperatingSystem)));
}

/// Runs the start-up health check of ADR 0013 section 3.7 now (it also runs
/// by itself before this crate's first draw). Binaries call it first thing at
/// start, so a broken generator stops them before any network or storage work.
///
/// Returns only if the generator passed; otherwise the process aborts (on the
/// web: the call traps and the Worker host terminates the Worker). Repeated
/// calls after a pass return at once.
pub fn check_generator() {
    pass_the_gate();
}

/// Fills `buffer` from the operating system's generator, or aborts the
/// process (ADR 0013 section 3.6). The only draw of this crate.
#[expect(
    clippy::disallowed_types,
    reason = "the one operating-system draw of this crate (ADR 0013 section 3.6); the type is written once, inside the body that the suppression-site digest pins"
)]
pub(crate) fn fill(buffer: &mut [u8]) {
    pass_the_gate();
    let mut draw = |mut source: rand09::rngs::OsRng| source.try_fill_bytes(buffer);
    if draw(rand09::rngs::OsRng).is_err() {
        fail();
    }
}

/// A node challenge nonce, 32 fresh bytes (ADR 0013 row 12; spec section 4.5):
/// the value a node sends in a Read or Register challenge. Not a secret, so it
/// is a plain array; it is only a freshness value, and no public-key primitive
/// is involved.
///
/// One draw per call through the aborting path of ADR 0013 section 3.6, with no
/// hedge until the persistent node secret exists (row 12; the hedge then goes
/// behind this same function). A generator failure aborts the process, so the call
/// always returns fresh bytes. Outside the one test helper of this crate only
/// `pigeon-node`'s `nonce_source.rs` may call it (the workspace
/// `disallowed-methods` entry of `tools/guards/clippy-bans.toml`).
#[must_use]
pub fn node_challenge_nonce() -> [u8; CHALLENGE_NONCE_BYTES] {
    let mut nonce = [0_u8; CHALLENGE_NONCE_BYTES];
    fill(&mut nonce);
    nonce
}

/// Length of a [`nonzero_block`]: the 32 bytes of ML-DSA's `rnd` (FIPS 204
/// Algorithm 2), the same length as `R`.
pub(crate) const BLOCK_LEN: usize = R_LEN;

/// One 32-byte block from [`fill`], refused (abort) when all zero, as `R` is
/// (ADR 0013 section 3.7): the signing randomness `rnd` of ML-DSA (ADR 0013
/// row 21, ADR 0012 section 2.8 condition 4). The tests plant the block with
/// the same hook as `R` (`tests::with_planted_r`).
pub(crate) fn nonzero_block(block: &mut [u8; BLOCK_LEN]) {
    draw_nonzero_r(block);
}

/// The generator handed to libsignal (`rand09::RngCore + CryptoRng`), over
/// [`fill`]: it never returns a partial or failed draw. libsignal key
/// generation stays on the plain OS generator in v1, without a hedge (ADR 0013
/// section 3.5, F5).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AbortingRng;

impl RngCore for AbortingRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0_u8; 4];
        fill(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0_u8; 8];
        fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        fill(destination);
    }
}

impl CryptoRng for AbortingRng {}

/// The hedged derivation of ADR 0013 section 3.2 with a fresh `R`, written
/// into `output` (which the caller owns, usually a secret block).
///
/// `secret` is the row's `S` and `extra` its `X` (empty, or the plaintext of
/// an AEAD nonce). Both are arrays, so their lengths are fixed per call site by
/// the type: a domain cannot be fed inputs of two lengths (canonical inputs,
/// section 3.2). `domain` is a registered `pigeon.random.*` string; `context`
/// lists the context fields in the order of the ADR 0013 table, each of fixed
/// length or prefixed with [`length_prefix`].
pub(crate) fn hedged<const S: usize, const X: usize, const L: usize>(
    domain: &[u8],
    secret: &[u8; S],
    extra: &[u8; X],
    context: &[&[u8]],
    output: &mut [u8; L],
) {
    let mut r = Zeroizing::new([0_u8; R_LEN]);
    draw_nonzero_r(&mut r);
    derive(&r, domain, secret, extra, context, output);
}

/// The fresh `R` of one hedged value; an all-zero `R` aborts (ADR 0013
/// section 3.7).
fn draw_nonzero_r(r: &mut [u8; R_LEN]) {
    planted_or_fresh(r);
    enforce(if all_zero(&r[..]) {
        Err(Refusal::AllZero)
    } else {
        Ok(())
    });
}

/// The fresh `R` of one hedged value (a planted one in the tests that check
/// the wiring of a row).
fn planted_or_fresh(r: &mut [u8; R_LEN]) {
    #[cfg(test)]
    if let Some(planted) = tests::planted_r() {
        *r = planted;
        return;
    }
    fill(r);
}

/// The derivation itself, deterministic in its inputs (the known-answer
/// tests call it with fixed `R`).
fn derive<const S: usize, const X: usize, const L: usize>(
    r: &[u8; R_LEN],
    domain: &[u8],
    secret: &[u8; S],
    extra: &[u8; X],
    context: &[&[u8]],
    output: &mut [u8; L],
) {
    derive_from_pieces(r, domain, &[&secret[..], &extra[..]], context, output);
}

/// The extract step of C1 with `salt`. A function of its own because a pinned
/// suppression site holds no macro (`tools/guards/keylint`).
#[expect(
    clippy::disallowed_types,
    reason = "the hedge construction of ADR 0013 section 3.2 lives here and nowhere else"
)]
fn extract_with_salt(salt: &[u8]) -> hkdf::HkdfExtract<Sha256> {
    hkdf::HkdfExtract::<Sha256>::new(Some(salt))
}

/// C1 over `ikm_pieces`, fed to HMAC one after the other (never joined into a
/// buffer): extract with `R` as the salt, wipe the PRK copy at once, expand
/// with `domain ‖ 0x00 ‖ context`. The one body of both hedged entries.
fn derive_from_pieces<const L: usize>(
    r: &[u8; R_LEN],
    domain: &[u8],
    ikm_pieces: &[&[u8]],
    context: &[&[u8]],
    output: &mut [u8; L],
) {
    const { assert!(L <= MAX_OUTPUT_LEN, "ADR 0013 section 3.2: L is at most 64") };
    let mut extract = extract_with_salt(&r[..]);
    for piece in ikm_pieces {
        extract.input_ikm(piece);
    }
    let (mut prk, expander) = extract.finalize();
    prk[..].zeroize();
    let mut info: Vec<&[u8]> = Vec::with_capacity(context.len() + 2);
    info.push(domain);
    info.push(&[0x00]);
    info.extend_from_slice(context);
    // `L ≤ 64` is checked at compile time above, far below HKDF-SHA-256's
    // limit of 255 · 32 bytes, so the only error of `expand` cannot happen.
    let _cannot_fail = expander.expand_multi_info(&info, output);
}

/// The extra input `X` of a variable-length row is longer than its `u32`
/// length prefix can state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExtraTooLong;

/// The hedged derivation of ADR 0013 section 3.2 for a row whose `X` is a
/// variable-length plaintext, given in `extra_pieces` (their concatenation is
/// the plaintext). As the section says for "a future domain with variable
/// plaintext", `X = u32 BE length ‖ plaintext`: this function writes the
/// length itself, so no caller can forget it and `S ‖ X` stays canonical. The
/// pieces are fed to HMAC one after the other and never joined; `R` is the
/// same aborting draw as [`hedged`] (an all-zero `R` aborts, the PRK copy is
/// wiped).
///
/// # Errors
///
/// [`ExtraTooLong`] if the pieces together are longer than `u32::MAX` bytes;
/// refused before `R` is drawn.
pub(crate) fn hedged_pieces<const S: usize, const L: usize>(
    domain: &[u8],
    secret: &[u8; S],
    extra_pieces: &[&[u8]],
    context: &[&[u8]],
    output: &mut [u8; L],
) -> Result<(), ExtraTooLong> {
    let length = extra_length_prefix(extra_pieces)?;
    let mut r = Zeroizing::new([0_u8; R_LEN]);
    draw_nonzero_r(&mut r);
    derive_pieces(&r, domain, secret, (&length, extra_pieces), context, output);
    Ok(())
}

/// The deterministic derivation of [`hedged_pieces`], for fixed `R`.
fn derive_pieces<const S: usize, const L: usize>(
    r: &[u8; R_LEN],
    domain: &[u8],
    secret: &[u8; S],
    (length, extra_pieces): (&[u8; 4], &[&[u8]]),
    context: &[&[u8]],
    output: &mut [u8; L],
) {
    let mut ikm_pieces: Vec<&[u8]> = Vec::with_capacity(extra_pieces.len() + 2);
    ikm_pieces.push(&secret[..]);
    ikm_pieces.push(length);
    ikm_pieces.extend_from_slice(extra_pieces);
    derive_from_pieces(r, domain, &ikm_pieces, context, output);
}

/// The `u32` big-endian length of the concatenated `pieces`.
fn extra_length_prefix(pieces: &[&[u8]]) -> Result<[u8; 4], ExtraTooLong> {
    let mut total: u64 = 0;
    for piece in pieces {
        total = total
            .checked_add(u64::try_from(piece.len()).map_err(|_| ExtraTooLong)?)
            .ok_or(ExtraTooLong)?;
    }
    u32::try_from(total)
        .map(u32::to_be_bytes)
        .map_err(|_| ExtraTooLong)
}

/// A context field longer than a `u16` length prefix can state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FieldTooLong;

/// The big-endian `u16` length prefix of a context field (ADR 0013 section
/// 3.2: "a u16 BE length prefix"). Every prefixed field here is an AAD of at
/// most 34 bytes.
///
/// # Errors
///
/// [`FieldTooLong`] for a field of more than 65535 bytes: the prefix is
/// refused, never saturated (one encoding per value).
pub(crate) fn length_prefix(field: &[u8]) -> Result<[u8; 2], FieldTooLong> {
    u16::try_from(field.len())
        .map(u16::to_be_bytes)
        .map_err(|_| FieldTooLong)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;

    use super::process_context::ProcessContext;
    use super::*;

    thread_local! {
        static PLANTED_R: Cell<Option<[u8; R_LEN]>> = const { Cell::new(None) };
    }

    /// The `R` planted for this thread, if any.
    pub(crate) fn planted_r() -> Option<[u8; R_LEN]> {
        PLANTED_R.with(Cell::get)
    }

    /// Runs `body` with every hedged draw of this thread using `r` (a
    /// constant generator, ADR 0013 rule 3.8.2).
    pub(crate) fn with_planted_r<T>(r: [u8; R_LEN], body: impl FnOnce() -> T) -> T {
        /// Clears the planted `R` when the scope ends, also when `body` panics.
        struct Unplant;
        impl Drop for Unplant {
            fn drop(&mut self) {
                PLANTED_R.with(|cell| cell.set(None));
            }
        }
        PLANTED_R.with(|cell| cell.set(Some(r)));
        let _unplant = Unplant;
        body()
    }

    /// The one call of [`node_challenge_nonce`] in this crate: every test goes
    /// through it, so the workspace ban of that function (ADR 0013 row 12) has
    /// one reviewed `expect` site here and one in `pigeon-node`.
    pub(crate) fn draw_challenge_nonce(out: &mut [u8; CHALLENGE_NONCE_BYTES]) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one test call of the challenge nonce draw of this crate (ADR 0013 row 12)"
        )]
        let nonce = super::node_challenge_nonce();
        *out = nonce;
    }

    /// The deterministic derivation, for the row tests in other modules.
    pub(crate) fn derive_with<const S: usize, const X: usize, const L: usize>(
        r: &[u8; R_LEN],
        domain: &[u8],
        secret: &[u8; S],
        extra: &[u8; X],
        context: &[&[u8]],
    ) -> [u8; L] {
        let mut output = [0_u8; L];
        derive(r, domain, secret, extra, context, &mut output);
        output
    }

    /// The deterministic derivation of [`hedged_pieces`], for fixed `R`.
    pub(crate) fn derive_pieces_with<const S: usize, const L: usize>(
        r: &[u8; R_LEN],
        domain: &[u8],
        secret: &[u8; S],
        extra_pieces: &[&[u8]],
        context: &[&[u8]],
    ) -> Result<[u8; L], ExtraTooLong> {
        let length = extra_length_prefix(extra_pieces)?;
        let mut output = [0_u8; L];
        derive_pieces(
            r,
            domain,
            secret,
            (&length, extra_pieces),
            context,
            &mut output,
        );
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

    struct Constant(u8);
    impl EntropySource for Constant {
        fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
            buffer.fill(self.0);
            Ok(())
        }
    }

    struct Failing;
    impl EntropySource for Failing {
        fn try_fill(&mut self, _: &mut [u8]) -> Result<(), ()> {
            Err(())
        }
    }

    /// Fills every block with zeros except the first byte, which counts up:
    /// never all zero, never repeated (the accepting control).
    struct Counting(u8);
    impl EntropySource for Counting {
        fn try_fill(&mut self, buffer: &mut [u8]) -> Result<(), ()> {
            buffer.fill(0);
            self.0 = self.0.wrapping_add(1);
            buffer[0] = self.0;
            Ok(())
        }
    }

    /// ADR 0013 rule 3.8.3: a planted all-zero and a planted constant
    /// generator are refused; a failing one too; a varying one passes.
    #[test]
    fn the_health_check_refuses_zero_constant_and_failing_generators() {
        assert_eq!(health_check(&mut Constant(0)), Err(Refusal::AllZero));
        assert_eq!(health_check(&mut Constant(0xa5)), Err(Refusal::Repeated));
        assert_eq!(health_check(&mut Failing), Err(Refusal::SourceError));
        assert_eq!(health_check(&mut Counting(0)), Ok(()));
        assert_eq!(health_check(&mut OperatingSystem), Ok(()));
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
            assert!(!all_zero(&nonce));
            assert_ne!(nonce, [0xff_u8; CHALLENGE_NONCE_BYTES]);
        }
    }

    #[test]
    fn all_zero_sees_any_set_bit() {
        assert!(all_zero(&[0; 32]));
        let mut one_bit = [0_u8; 32];
        one_bit[31] = 0x80;
        assert!(!all_zero(&one_bit));
    }

    #[test]
    fn the_aborting_generator_fills_and_varies() {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        AbortingRng.fill_bytes(&mut first);
        AbortingRng.fill_bytes(&mut second);
        assert_ne!(first, second);
        assert!(!all_zero(&first));
        let _: u64 = AbortingRng.next_u64();
    }

    /// ADR 0013 section 3.2: under a constant `R`, distinct (plaintext, AAD)
    /// give distinct nonces, distinct preambles give distinct salts, and a
    /// constant `R` with a constant `S` gives one value per input (the
    /// nonce is bound to what it protects).
    #[test]
    fn a_constant_r_still_gives_distinct_nonces_and_salts_for_distinct_inputs() {
        let r = [0x42_u8; 32];
        let hedge_key = counting::<32>(0x60);
        let nonce = |plaintext: &[u8; 32], aad: &[u8]| -> [u8; 12] {
            derive_with(
                &r,
                WRAP_NONCE_DOMAIN,
                &hedge_key,
                plaintext,
                &[&length_prefix(aad).expect("short"), aad],
            )
        };
        let a = nonce(&[1; 32], b"aad one");
        assert_ne!(a, nonce(&[2; 32], b"aad one"), "another plaintext");
        assert_ne!(a, nonce(&[1; 32], b"aad two"), "another AAD");
        assert_eq!(a, nonce(&[1; 32], b"aad one"), "same inputs, same nonce");
        let salt = |preamble: &[u8; 4]| -> [u8; 16] {
            derive_with(&r, WRAP_SALT_DOMAIN, &hedge_key, &[], &[preamble])
        };
        assert_ne!(salt(&[1, 0x03, 0x20, 0]), salt(&[1, 0x03, 0x20, 1]));
        assert_ne!(salt(&[1, 0x01, 0x10, 0]), salt(&[1, 0x02, 0x01, 0]));
        // The domain separates two rows with the same inputs.
        let same_inputs: [u8; 16] = derive_with(&r, WRAP_NONCE_DOMAIN, &hedge_key, &[], &[]);
        let other: [u8; 16] = derive_with(&r, WRAP_SALT_DOMAIN, &hedge_key, &[], &[]);
        assert_ne!(same_inputs, other);
    }

    /// Either input is enough: changing only `R` or only `S` changes the output.
    #[test]
    fn the_output_depends_on_r_and_on_the_secret() {
        let base: [u8; 32] = derive_with(&[1; 32], DATABASE_KEY_DOMAIN, &[2; 32], &[], &[&[1]]);
        let other_r: [u8; 32] = derive_with(&[3; 32], DATABASE_KEY_DOMAIN, &[2; 32], &[], &[&[1]]);
        let other_s: [u8; 32] = derive_with(&[1; 32], DATABASE_KEY_DOMAIN, &[4; 32], &[], &[&[1]]);
        assert_ne!(base, other_r);
        assert_ne!(base, other_s);
    }

    /// `S ‖ X` is fed as one IKM: moving a byte between `S` and `X` gives the
    /// same output, which is why every domain fixes their lengths (canonical
    /// inputs, ADR 0013 section 3.2).
    #[test]
    fn s_and_x_are_one_ikm_so_their_lengths_are_fixed_per_domain() {
        let joined: [u8; 16] = derive_with(&[9; 32], WRAP_SALT_DOMAIN, &[1, 2, 3, 4], &[], &[]);
        let split: [u8; 16] = derive_with(&[9; 32], WRAP_SALT_DOMAIN, &[1, 2], &[3, 4], &[]);
        assert_eq!(joined, split);
    }

    #[test]
    fn a_planted_r_is_used_only_inside_its_scope() {
        let planted: [u8; 16] = with_planted_r([7; 32], || {
            let mut output = [0_u8; 16];
            hedged(
                WRAP_SALT_DOMAIN,
                &[1; 32],
                &[],
                &[&[1, 3, 0x20, 0]],
                &mut output,
            );
            output
        });
        assert_eq!(
            planted,
            derive_with::<32, 0, 16>(
                &[7; 32],
                WRAP_SALT_DOMAIN,
                &[1; 32],
                &[],
                &[&[1, 3, 0x20, 0]]
            )
        );
        let mut fresh = [0_u8; 16];
        hedged(
            WRAP_SALT_DOMAIN,
            &[1; 32],
            &[],
            &[&[1, 3, 0x20, 0]],
            &mut fresh,
        );
        assert_ne!(fresh, planted, "outside the scope R is fresh again");
    }

    /// The pieces entry is `hedged` with `X = u32 BE length ‖ plaintext`, however the
    /// plaintext is cut into pieces.
    #[test]
    fn hedged_pieces_is_hedged_over_the_length_prefixed_plaintext() {
        let r = counting::<32>(0xa0);
        let secret = counting::<32>(0x60);
        let plaintext = counting::<37>(0x10);
        let mut prefixed = 37_u32.to_be_bytes().to_vec();
        prefixed.extend_from_slice(&plaintext);
        let context: [&[u8]; 2] = [&[1, 2], &[3]];
        let expected: [u8; 32] = {
            let mut output = [0_u8; 32];
            let ikm = [&secret[..], &prefixed[..]].concat();
            derive_from_pieces(&r, WRAP_NONCE_DOMAIN, &[&ikm], &context, &mut output);
            output
        };
        for cut in [&[37_usize][..], &[0, 37], &[1, 36], &[10, 20, 7], &[37, 0]] {
            let mut pieces: Vec<&[u8]> = Vec::new();
            let mut start = 0;
            for length in cut {
                pieces.push(&plaintext[start..start + length]);
                start += length;
            }
            let got: [u8; 32] =
                derive_pieces_with(&r, WRAP_NONCE_DOMAIN, &secret, &pieces, &context)
                    .expect("short");
            assert_eq!(got, expected, "cut {cut:?}");
        }
    }

    /// The length of `X` is part of the input: a plaintext and the same
    /// plaintext with a byte moved from the plaintext into the context differ.
    #[test]
    fn hedged_pieces_binds_the_length_of_the_plaintext() {
        let r = [7_u8; 32];
        let secret = [1_u8; 32];
        let long: [u8; 32] =
            derive_pieces_with(&r, WRAP_NONCE_DOMAIN, &secret, &[&[1, 2, 3]], &[&[]])
                .expect("short");
        let short: [u8; 32] =
            derive_pieces_with(&r, WRAP_NONCE_DOMAIN, &secret, &[&[1, 2]], &[&[3]]).expect("short");
        assert_ne!(long, short);
        let empty: [u8; 32] =
            derive_pieces_with(&r, WRAP_NONCE_DOMAIN, &secret, &[], &[]).expect("short");
        let empty_piece: [u8; 32] =
            derive_pieces_with(&r, WRAP_NONCE_DOMAIN, &secret, &[&[]], &[]).expect("short");
        assert_eq!(empty, empty_piece, "empty pieces add nothing");
        let fixed: [u8; 32] = derive_with(&r, WRAP_NONCE_DOMAIN, &secret, &[0, 0, 0, 0], &[]);
        assert_eq!(empty, fixed, "an empty plaintext is X = 00 00 00 00");
    }

    #[test]
    fn the_length_prefix_of_the_pieces_counts_all_of_them() {
        assert_eq!(extra_length_prefix(&[]), Ok([0; 4]));
        assert_eq!(extra_length_prefix(&[&[1; 3], &[2; 5]]), Ok([0, 0, 0, 8]));
    }

    /// `X` longer than its `u32` prefix can state is refused before `R` is drawn:
    /// under a planted all-zero `R` (which would abort) the call returns the error.
    /// One lazily zeroed 1 GiB buffer is referenced several times, never copied.
    #[test]
    fn pieces_longer_than_u32_max_are_refused_before_r_is_drawn() {
        if usize::BITS < 64 {
            // A 1 GiB buffer does not fit a 32-bit address space.
            return;
        }
        let buffer = vec![0_u8; 1 << 30];
        let piece: &[u8] = &buffer;
        let exactly_one_over: [&[u8]; 4] = [piece; 4];
        let well_over: [&[u8]; 5] = [piece; 5];
        let at_the_limit: [&[u8]; 4] = [piece, piece, piece, &piece[1..]];
        assert_eq!(
            extra_length_prefix(&at_the_limit),
            Ok(u32::MAX.to_be_bytes())
        );
        for pieces in [&exactly_one_over[..], &well_over[..]] {
            assert_eq!(extra_length_prefix(pieces), Err(ExtraTooLong));
            let mut output = [0_u8; 32];
            let outcome = with_planted_r([0; 32], || {
                hedged_pieces(WRAP_NONCE_DOMAIN, &[1; 32], pieces, &[], &mut output)
            });
            assert_eq!(outcome, Err(ExtraTooLong));
        }
    }

    #[test]
    fn a_planted_r_is_used_by_the_pieces_entry() {
        let planted: [u8; 32] = with_planted_r([7; 32], || {
            let mut output = [0_u8; 32];
            hedged_pieces(
                WRAP_NONCE_DOMAIN,
                &[1; 32],
                &[&[9, 9]],
                &[&[4]],
                &mut output,
            )
            .expect("short");
            output
        });
        let expected: [u8; 32] =
            derive_pieces_with(&[7; 32], WRAP_NONCE_DOMAIN, &[1; 32], &[&[9, 9]], &[&[4]])
                .expect("short");
        assert_eq!(planted, expected);
    }

    /// The child side of the abort tests: does nothing unless the parent test
    /// set the variable, then fails the way the variable names.
    const CHILD_VARIABLE: &str = "PIGEON_PS235_ABORT_CHILD";

    #[test]
    fn abort_child() {
        match std::env::var(CHILD_VARIABLE).as_deref() {
            Ok("health") => enforce(health_check(&mut Constant(0))),
            Ok("zero-r") => {
                let mut output = [0_u8; 16];
                with_planted_r([0; 32], || {
                    hedged(WRAP_SALT_DOMAIN, &[1; 32], &[], &[], &mut output);
                });
            }
            Ok("zero-r-pieces") => {
                let mut output = [0_u8; 32];
                with_planted_r([0; 32], || {
                    let _ = hedged_pieces(WRAP_NONCE_DOMAIN, &[1; 32], &[&[1]], &[], &mut output);
                });
            }
            Ok("zero-block") => {
                let mut block = [0_u8; BLOCK_LEN];
                with_planted_r([0; R_LEN], || nonzero_block(&mut block));
            }
            Ok("poisoned") => {
                POISONED.store(true, Ordering::SeqCst);
                let mut buffer = [0_u8; 8];
                fill(&mut buffer);
            }
            Ok("challenge-nonce-poisoned") => {
                POISONED.store(true, Ordering::SeqCst);
                draw_challenge_nonce(&mut [0_u8; CHALLENGE_NONCE_BYTES]);
            }
            _ => return,
        }
        // Reaching this line means the process was not stopped.
        std::process::exit(0);
    }

    fn run_child(case: &str) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "random::tests::abort_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_VARIABLE, case)
            .output()
            .expect("the test binary runs")
    }

    /// ADR 0013 section 3.6 and 3.7: a refused health check, an all-zero `R`,
    /// an all-zero ML-DSA block and any draw after the
    /// poison flag is set end the process with an
    /// abort (no exit code: killed by a signal) and the one fixed line.
    #[test]
    fn every_refusal_aborts_the_process_with_the_fixed_line() {
        for case in [
            "health",
            "zero-r",
            "zero-r-pieces",
            "zero-block",
            "poisoned",
            "challenge-nonce-poisoned",
        ] {
            let output = run_child(case);
            assert!(!output.status.success(), "{case}: the process went on");
            assert_ne!(output.status.code(), Some(0), "{case}: not a normal exit");
            assert_ne!(
                output.status.code(),
                Some(101),
                "{case}: an abort, not a panic"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("the operating-system random generator failed"),
                "{case}: {stderr}"
            );
        }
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

    /// Every hedged domain of this card against its OpenSSL known answer,
    /// with exactly the `S`, `X` and context layout of the ADR 0013 table.
    #[test]
    fn every_hedged_domain_matches_its_openssl_known_answer() {
        let r = counting::<32>(0xa0);
        let hedge_key = counting::<32>(0x60);
        let root_key = counting::<32>(0x20);
        let database_key = counting::<32>(0x80);
        let preamble = [1_u8, 0x03, 0x20, 0x00];
        let mut header = vec![1_u8, 0x13];
        header.extend_from_slice(&262_144_u32.to_le_bytes());
        header.extend_from_slice(&3_u32.to_le_bytes());
        header.extend_from_slice(&4_u32.to_le_bytes());
        header.extend_from_slice(&counting::<16>(0));
        let wrap_aad = [header.as_slice(), &preamble].concat();
        let database_aad = [b"pigeon.store.sqlcipher.v1".as_slice(), &[1]].concat();

        let salt: [u8; 16] = derive_with(&r, WRAP_SALT_DOMAIN, &hedge_key, &[], &[&preamble]);
        assert_eq!(salt, kat("wrap-salt"));
        let nonce: [u8; 12] = derive_with(
            &r,
            WRAP_NONCE_DOMAIN,
            &hedge_key,
            &root_key,
            &[&length_prefix(&wrap_aad).expect("short"), &wrap_aad],
        );
        assert_eq!(nonce, kat("wrap-nonce"));
        let key: [u8; 32] = derive_with(&r, DATABASE_KEY_DOMAIN, &hedge_key, &[], &[&[1]]);
        assert_eq!(key, kat("database-key"));
        let key_nonce: [u8; 12] = derive_with(
            &r,
            DATABASE_KEY_NONCE_DOMAIN,
            &hedge_key,
            &database_key,
            &[&length_prefix(&database_aad).expect("short"), &database_aad],
        );
        assert_eq!(key_nonce, kat("database-key-nonce"));
        let seed = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
        let process_context = ProcessContext::from_parts(1_792_800_000_123, 5).to_bytes();
        let root: [u8; 32] = derive_with(&r, ROOT_KEY_DOMAIN, seed, &[], &[&process_context]);
        assert_eq!(root, kat("root-key"));
        let device_key: [u8; 32] = derive_with(
            &r,
            DEVICE_AUTH_KEY_DOMAIN,
            &hedge_key,
            &[],
            &[&process_context],
        );
        assert_eq!(device_key, kat("device-auth-key"));
        // ADR 0013 row 20: S = HK, no X, the process
        // context (start time ‖ counter).
        let os_keychain_value: [u8; 32] = derive_with(
            &r,
            OS_KEYCHAIN_VALUE_DOMAIN,
            &hedge_key,
            &[],
            &[&process_context],
        );
        assert_eq!(os_keychain_value, kat("os-keychain-value"));
    }

    #[test]
    fn an_over_long_context_field_is_refused_not_saturated() {
        assert_eq!(length_prefix(&[0; 34]), Ok([0, 34]));
        assert_eq!(length_prefix(&vec![0; 65_535]), Ok([0xff, 0xff]));
        assert_eq!(length_prefix(&vec![0; 65_536]), Err(FieldTooLong));
    }

    #[test]
    fn a_panic_inside_the_planted_scope_does_not_leave_r_planted() {
        let outcome = std::panic::catch_unwind(|| with_planted_r([5; 32], || panic!("planted")));
        assert!(outcome.is_err());
        assert_eq!(planted_r(), None);
    }

    #[test]
    fn a_planted_nonzero_block_is_used_as_is() {
        let mut block = [0_u8; BLOCK_LEN];
        with_planted_r([9; R_LEN], || nonzero_block(&mut block));
        assert_eq!(block, [9; BLOCK_LEN]);
    }
}
