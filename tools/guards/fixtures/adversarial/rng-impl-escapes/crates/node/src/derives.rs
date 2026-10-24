// SPDX-License-Identifier: AGPL-3.0-only
//! A derive or attribute macro that names a generator trait: refused, since
//! the guard cannot see the `impl` it writes (PS-367).

#[derive(Debug, RngCore)]
struct Plain;

#[derive(Clone, rand_core::CryptoRng)]
struct Qualified;

#[derive(
    Debug,
    SeedableRng,
)]
struct OverLines;

#[cfg_attr(feature = "x", derive(TryRng))]
struct Conditional;

#[implement(TryCryptoRng)]
struct AttributeMacro;

#[generator(kind = "Generator")]
struct StringArgument;

#[generator(kind = "rand_core::RngCore")]
struct PathInString;

// Accepted false positive: text that only mentions a trait is refused too.
#[doc = "RngCore is a trait"]
struct Documented;

// Not reported: a derive whose name only the dependency knows, and doc text
// that names no trait.
#[derive(Debug, DeriveGenerator)]
struct Pinned;

#[doc = "A generator is a trait"]
struct DocumentedLookalike;
