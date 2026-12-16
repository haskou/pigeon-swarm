// SPDX-License-Identifier: AGPL-3.0-only
//! The one way the crypto crates draw randomness (ADR 0013), three
//! constructions, each a review item of ADR 0013 section 4:
//!
//! - C3, the aborting draw path (`fill`, `AbortingRng`): `OsRng` per value; an
//!   error sets the poison flag and aborts (section 3.6); `wasm32` checks the
//!   flag first.
//! - C2, the health check, once per process below the gate (section 3.7).
//! - C1, the hedged derivation (`hedge`; section 3.2): unpredictable if `R` or
//!   `S` is good; an all-zero `R` is refused.
//!
//! The operating-system generator is named in two bodies of this file, the one
//! of `fill` and the one of the `EntropySource` of the health check, and nowhere
//! else of the workspace (`tools/guards`, `random_sites.rs`). No public
//! function takes `R`, a domain label or an output length that the domain does
//! not fix. Details: ADR 0013 section 3.9, `random.rs`.

use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use rand09::{CryptoRng, RngCore, TryRngCore as _};
use zeroize::Zeroizing;

pub mod hedge;

/// Length of `R` (ADR 0013 section 3.2).
const R_LEN: usize = 32;
/// Length of each health-check block (ADR 0013 section 3.7).
const HEALTH_BLOCK_LEN: usize = 32;
/// The one line written before the abort (ADR 0013 section 3.6): no bytes, no
/// error detail.
const FAILURE_MESSAGE: &[u8] = b"the operating-system random generator failed\n";

/// Length of a [`nonzero_block`]: the 32 bytes of ML-DSA's `rnd` (FIPS 204
/// Algorithm 2), the same length as `R`.
pub const BLOCK_LEN: usize = R_LEN;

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
pub(crate) fn all_zero(bytes: &[u8]) -> bool {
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
/// by itself before the first draw). Binaries call it first thing at start, so
/// a broken generator stops them before any network or storage work.
///
/// Returns only if the generator passed; otherwise the process aborts (on the
/// web: the call traps and the Worker host terminates the Worker). Repeated
/// calls after a pass return at once.
pub fn check_generator() {
    pass_the_gate();
}

/// Fills `buffer` from the operating system's generator, or aborts the
/// process (ADR 0013 section 3.6). The only draw of the workspace.
pub fn fill(buffer: &mut [u8]) {
    pass_the_gate();
    let mut draw = |mut source: rand09::rngs::OsRng| source.try_fill_bytes(buffer);
    if draw(rand09::rngs::OsRng).is_err() {
        fail();
    }
}

/// One 32-byte block from [`fill`], refused (abort) when all zero, as `R` is
/// (ADR 0013 section 3.7): the signing randomness `rnd` of ML-DSA (ADR 0013
/// row 21, ADR 0012 section 2.8 condition 4). The tests plant the block with
/// the same hook as `R`.
pub fn nonzero_block(block: &mut [u8; BLOCK_LEN]) {
    draw_nonzero_r(block);
}

/// The generator handed to libsignal (`rand09::RngCore + CryptoRng`), over
/// [`fill`]: it never returns a partial or failed draw. libsignal key
/// generation stays on the plain OS generator, without a hedge (ADR 0013
/// section 3.5, F5).
#[derive(Debug, Clone, Copy, Default)]
pub struct AbortingRng;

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

/// The fresh `R` of one hedged value; an all-zero `R` aborts (ADR 0013
/// section 3.7).
fn draw_nonzero_r(r: &mut [u8; R_LEN]) {
    fresh_r(r);
    enforce(if all_zero(&r[..]) {
        Err(Refusal::AllZero)
    } else {
        Ok(())
    });
}

/// The fresh `R` of one hedged value (a planted one in the tests that check
/// the wiring of a row).
fn fresh_r(r: &mut [u8; R_LEN]) {
    fill(r);
    #[cfg(feature = "test-support")]
    crate::random::hedge::plant_r(r);
}

#[cfg(test)]
mod health_tests;
#[cfg(test)]
mod tests;
