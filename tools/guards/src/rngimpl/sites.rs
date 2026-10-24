// SPDX-License-Identifier: AGPL-3.0-only
//! The table of files that may hold a hand-written generator trait
//! implementation, and exactly which ones (see "Pinned impls" in
//! [`super`]).

/// One implementation an approved site may hold: a generator trait and the
/// type it is implemented for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedImpl {
    /// The name of one of [`super::RNG_TRAIT_NAMES`].
    pub trait_name: &'static str,
    /// The self type as the guard reads it: the tokens between `for` and the
    /// body (or `where`), without whitespace. A pair listed once allows one
    /// `impl`; a second one is refused.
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

/// The files that may implement a generator trait. Every entry is backed by
/// an ADR; `tests/rng_impls.rs` fails when a file or an implementation
/// vanishes, so the table cannot go stale. Aliases, macro fragments and
/// unparseable headers are refused even here.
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
        reason: "a stand-in generator in a lint negative control that needs the `lint-negative-controls` feature and is never run (ADR 0012 section 2.8 condition 6, PS-265)",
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
