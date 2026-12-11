// SPDX-License-Identifier: AGPL-3.0-only
//! The one data file of the randomness rules (ADR 0013 section 3.8): the draw sites that
//! section 3.3 approves, the generator types no body or item may hold outside them, and the
//! files that may hold a hand-written generator trait implementation.
//!
//! Consts and `core` only. The lexical scans `drawsite` and `rngimpl` read the sites, and
//! `tests/clippy_bans/randomness.rs` closes `GENERATOR_TYPES` against the clippy ban list.

/// A function whose body may hold generators, and the generators it may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawFunction {
    /// The owner path as the suppression-site printer writes it, relative to the crate
    /// (`random::{impl#0}::try_fill`): the definition path with impl disambiguators.
    pub owner: &'static str,
    /// The generators of [`GENERATOR_TYPES`] the body may hold: only the operating-system
    /// generators, `rand_core::OsRng` and `getrandom::SysRng` (ADR 0013 section 3.1).
    pub generators: &'static [&'static str],
}

/// A file that ADR 0013 section 3.3 approves for drawing from the operating
/// system's generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawSite {
    /// The workspace crate.
    pub crate_name: &'static str,
    /// The file, relative to the crate directory, with `/` separators.
    pub file: &'static str,
    /// The names of `OS_GENERATOR_NAMES` the file may use, for the lexical scans. No file may use
    /// the `getrandom` package.
    pub names: &'static [&'static str],
    /// The functions of the file whose bodies may hold a generator (`drawsite`).
    pub functions: &'static [DrawFunction],
}

/// The approved draw sites (ADR 0013 section 3.3 and section 3.8 rules 1 and 4). Every other
/// non-test file refuses the names of `OS_GENERATOR_NAMES` and `getrandom`, and so does every body of
/// this file outside the draw functions. The draw functions are `random::fill` and the
/// `EntropySource` impl of `OperatingSystem` in `crates/crypto/src/random.rs`; the challenge nonce of
/// the node (row 12) draws through `pigeon_crypto::random::node_challenge_nonce`. The unit tests of
/// `pigeon-keys` draw through `test_rng::test_rng`, a function compiled for tests only. An entry whose file,
/// function or name vanishes fails `tests/draw_sites.rs`, so the table cannot go stale.
pub const DRAW_SITES: &[DrawSite] = &[
    // The one aborting draw path of the crypto crate (section 3.6).
    DrawSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        names: &["OsRng"],
        functions: &[
            DrawFunction {
                owner: "random::fill",
                generators: &["rand_core::OsRng"],
            },
            DrawFunction {
                owner: "random::{impl#0}::try_fill",
                generators: &["rand_core::OsRng"],
            },
        ],
    },
    // The test draw of the key adapter's unit tests (section 3.8 rule 4): compiled for tests
    // only, the adapter's product code draws nothing.
    DrawSite {
        crate_name: "pigeon-keys",
        file: "src/test_rng.rs",
        names: &["OsRng"],
        functions: &[DrawFunction {
            owner: "test_rng::test_rng",
            generators: &["rand_core::OsRng"],
        }],
    },
];

/// The generator types, as paths: the defining items of the clippy `disallowed-types` rows (which
/// match through every re-export path and every version of the crate, `rand_core` 0.6 and 0.9 both
/// define `OsRng`, `getrandom` 0.4 defines `SysRng`). `OsRng` and `SysRng` are the operating
/// system's generators, allowed only in the bodies of [`DRAW_SITES`] functions that list them (the rows carry
/// `#[expect]` there);
/// `ThreadRng` and the mock `StepRng` are allowed nowhere. Closed by `tests/clippy_bans.rs`
/// against the type entries of the clippy ban list.
pub const GENERATOR_TYPES: &[&str] = &[
    "rand_core::OsRng",
    "getrandom::SysRng",
    "rand::rngs::ThreadRng",
    "rand::rngs::mock::StepRng",
];

/// One implementation an approved site may hold: a generator trait and the
/// type it is implemented for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedImpl {
    /// The name of one of `RNG_TRAIT_NAMES`.
    pub trait_name: &'static str,
    /// The self type as the lexical guard reads it: the tokens between `for` and the body (or
    /// `where`), without whitespace. A pair listed once allows one `impl`; a second one is refused.
    pub self_type: &'static str,
}

/// A file that may hold hand-written generator trait implementations, and
/// exactly which ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngImplSite {
    /// The workspace crate.
    pub crate_name: &'static str,
    /// The file, relative to the crate directory, with `/` separators.
    pub file: &'static str,
    /// The implementations the file may hold, each once.
    pub impls: &'static [AllowedImpl],
    /// Why the file is excused, with the ADR or card that says so.
    pub reason: &'static str,
}

/// The files that may implement a generator trait. Every entry is backed by an ADR;
/// `tests/rng_impls.rs` fails when a file or an implementation vanishes, so the table cannot go
/// stale. Aliases, macro fragments and unparseable headers
/// are refused even here.
pub const RNG_IMPL_SITES: &[RngImplSite] = &[
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        impls: &[
            AllowedImpl {
                trait_name: "RngCore",
                self_type: "AbortingRng",
            },
            AllowedImpl {
                trait_name: "CryptoRng",
                self_type: "AbortingRng",
            },
        ],
        reason: "AbortingRng, the one crate-private draw path handed to libsignal (ADR 0013 sections 3.5 and 3.6)",
    },
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "src/identity_pq.rs",
        impls: &[
            AllowedImpl {
                trait_name: "TryRng",
                self_type: "OneShotBlock",
            },
            AllowedImpl {
                trait_name: "TryCryptoRng",
                self_type: "OneShotBlock",
            },
        ],
        reason: "OneShotBlock, the one-shot randomness of ML-DSA signing, one 32-byte block drawn through the aborting path (ADR 0012 section 2.8 condition 4, ADR 0013 row 21)",
    },
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "examples/forbidden_ml_dsa_calls.rs",
        impls: &[
            AllowedImpl {
                trait_name: "TryRng",
                self_type: "Zeros",
            },
            AllowedImpl {
                trait_name: "TryCryptoRng",
                self_type: "Zeros",
            },
        ],
        reason: "a stand-in generator in a lint negative control that needs the `lint-negative-controls` feature and is never run (ADR 0012 section 2.8 condition 6)",
    },
    RngImplSite {
        crate_name: "pigeon-keys",
        file: "src/canary_tests.rs",
        impls: &[
            AllowedImpl {
                trait_name: "RngCore",
                self_type: "AcvpRandomness",
            },
            AllowedImpl {
                trait_name: "CryptoRng",
                self_type: "AcvpRandomness",
            },
        ],
        reason: "AcvpRandomness, the known-answer interface of a unit-test module that replays the published ACVP randomness to libsignal's ML-KEM-1024 (ADR 0001 sections 2.6 and 2.9)",
    },
];

/// The implementations `file` of `crate_name` may hold, or an empty list when
/// it is not an approved site. `file` is relative to the crate directory.
#[must_use]
pub fn allowed_rng_impls(crate_name: &str, file: &str) -> &'static [AllowedImpl] {
    RNG_IMPL_SITES
        .iter()
        .find(|site| site.crate_name == crate_name && site.file == file)
        .map_or(&[], |site| site.impls)
}
