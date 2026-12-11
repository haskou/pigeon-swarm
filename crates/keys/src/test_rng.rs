// SPDX-License-Identifier: AGPL-3.0-only
//! The generator of the adapter's own unit tests. The adapter's product code
//! draws nothing itself: every product call takes the caller's draw path
//! (ADR 0013 section 3.5), which lives in `pigeon-crypto`. The unit tests draw
//! from the operating-system generator through the standard `UnwrapErr`
//! adapter, so a failed draw fails the test. Compiled for tests only.

use rand09::{CryptoRng, TryRngCore as _};

/// The operating-system generator, a fresh handle per call.
#[expect(
    clippy::disallowed_types,
    reason = "the test draw of the adapter's unit tests: the operating-system generator through the standard UnwrapErr adapter; the adapter's product code draws nothing (ADR 0013 section 3.8 rule 4)"
)]
pub(crate) fn test_rng() -> impl CryptoRng {
    let wrap = |source: rand09::rngs::OsRng| source.unwrap_err();
    wrap(rand09::rngs::OsRng)
}
