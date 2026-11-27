// SPDX-License-Identifier: AGPL-3.0-only
//! The data of the source rules of spec §2.2. The dependency-policy tables (the edge table,
//! the crypto and codec patterns, the toolkit lists, the vendored rows) are in
//! `metadata_check.py`.
//!
//! Changing anything here changes the architecture: it needs a technical
//! director review (and an ADR when it adds an edge the spec does not name).

/// The only crate allowed to depend directly on cryptographic libraries, and the one that
/// names the `rand` 0.9 series.
pub const CRYPTO_CRATE: &str = "pigeon-crypto";

/// The only crate (with [`WIN32_CRATE`]) allowed to contain platform `cfg` in its sources and
/// build script. Every other workspace member is scanned (spec §2.2, handbook: "only `platform` has platform `cfg`").
pub const PLATFORM_CRATE: &str = "pigeon-platform";

/// The one crate that holds every Win32 `unsafe` call (ADR 0004 section 11): with
/// [`PLATFORM_CRATE`], the only one that may carry platform `cfg`.
pub const WIN32_CRATE: &str = "pigeon-win32";

/// Whether `name` may contain platform `cfg` (sources and build script): [`PLATFORM_CRATE`] and
/// [`WIN32_CRATE`], whose Windows half only exists under `cfg(windows)`.
#[must_use]
pub fn may_have_platform_cfg(name: &str) -> bool {
    name == PLATFORM_CRATE || name == WIN32_CRATE
}

/// The feature of [`PLATFORM_CRATE`] that exposes its test doubles
/// (`FixedClock`, `ManualClock`); only `[dev-dependencies]` may enable it
/// (`crates/platform/Cargo.toml`, `[features]`).
pub const PLATFORM_TEST_SUPPORT_FEATURE: &str = "test-support";

/// The feature of [`CRYPTO_CRATE`] that exposes its test-only constructors
/// (`TemporaryIdentity::generate_with_registration_id`); only
/// `[dev-dependencies]` may enable it (`crates/crypto/Cargo.toml`, `[features]`,
/// PS-611).
pub const CRYPTO_TEST_SUPPORT_FEATURE: &str = "test-support";

/// The crate that owns the `test-support` feature of
/// [`SDK_TEST_SUPPORT_FEATURE`].
pub const SDK_CRATE: &str = "pigeon-sdk";

/// The feature of [`SDK_CRATE`] that exposes `Profile::device_for_test`, the
/// device signing key for the integration tests; only `[dev-dependencies]`
/// may enable it (`crates/sdk/Cargo.toml`, `[features]`).
pub const SDK_TEST_SUPPORT_FEATURE: &str = "test-support";

/// The source of every crates.io package in `Cargo.lock`.
pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The `rand` package (ADR 0001 rule 9, amendment A3).
pub const RAND_PACKAGE: &str = "rand";

/// The clippy lints that carry the crate-local `disallowed-methods` and
/// `disallowed-types` lists (PS-098, ADR 0002 section 2.4): suppressing one
/// silences every entry of the list at once.
pub const GUARDED_LINTS: &[&str] = &["disallowed_methods", "disallowed_types"];

/// Old names of the [`GUARDED_LINTS`] that rustc still accepts as aliases
/// (`(old, current)`): `#[allow(clippy::disallowed_type)]` silences the
/// current lint, and `#[allow(renamed_and_removed_lints)]` hides the rename
/// warning. They count as the lint they stand for.
pub const RENAMED_GUARDED_LINTS: &[(&str, &str)] = &[
    ("disallowed_method", "disallowed_methods"),
    ("disallowed_type", "disallowed_types"),
];

/// The guarded lint that `name` stands for: the lint itself, or one of its
/// old names ([`RENAMED_GUARDED_LINTS`]). A `-` counts as `_`, because
/// rustc accepts `-A clippy::disallowed-types` on the command line.
#[must_use]
pub fn guarded_lint(name: &str) -> Option<&'static str> {
    let name = name.replace('-', "_");
    GUARDED_LINTS
        .iter()
        .copied()
        .find(|lint| *lint == name)
        .or_else(|| {
            RENAMED_GUARDED_LINTS
                .iter()
                .find(|(old, _)| *old == name)
                .map(|(_, current)| *current)
        })
}

/// Whether `name` is one of [`GUARDED_CLIPPY_GROUPS`] (with `-` read as `_`).
#[must_use]
pub fn is_guarded_group(name: &str) -> bool {
    let name = name.replace('-', "_");
    GUARDED_CLIPPY_GROUPS.contains(&name.as_str())
}

/// The cargo feature that compiles the negative-control examples of the
/// `clippy.toml` of a crate in [`NEGATIVE_CONTROL_CRATES`]. They must not
/// compile, so no manifest, script or config outside those crates' own
/// definition may enable it (PS-098); only the crate's
/// `tests/clippy_disallowed.rs` does, on the command line.
pub const NEGATIVE_CONTROL_FEATURE: &str = "lint-negative-controls";

/// The crates whose manifest may define [`NEGATIVE_CONTROL_FEATURE`] and name
/// it in the `required-features` of an `[[example]]`: `pigeon-crypto` (PS-098)
/// and `pigeon-sdk` (PS-816, the fixture of its `clippy.toml` ban of the own
/// list signer). A closed list: a third crate is a reviewed change here. The
/// definition in every crate but `pigeon-crypto` must be exactly
/// `lint-negative-controls = []`, so it cannot pull a dependency or a feature
/// of another crate along.
pub const NEGATIVE_CONTROL_CRATES: &[&str] = &[CRYPTO_CRATE, "pigeon-sdk"];

/// Clippy lint groups that contain a [`GUARDED_LINTS`] lint (both are in
/// `clippy::style`, and `clippy::all` contains `style`). Suppressing a group
/// is refused everywhere: no module has a reason to silence them all.
pub const GUARDED_CLIPPY_GROUPS: &[&str] = &["all", "style"];

/// The rustc group `warnings`, which contains every clippy warning-level lint.
pub const WARNINGS_GROUP: &str = "warnings";

/// Attributes that lower a lint below `deny`: `allow`, `expect` (an
/// unfulfilled `expect` fails, but a fulfilled one suppresses just as `allow`
/// does) and `warn` (which turns the `-D` of a command line into a warning
/// for the item).
pub const SUPPRESSING_ATTRIBUTES: &[&str] = &["allow", "expect", "warn"];

/// The cfg whose negation gates the key adapter's suppression: the audit clippy pass of
/// `just guards` sets it (`--cfg pigeon_keys_audit`) and so sees the adapter without the
/// suppression (PS-796, ADR 0001 PS-785 amendment). It is declared in the root `Cargo.toml`
/// (`unexpected_cfgs`), and the keylint driver refuses it anywhere in `src/keys` but this one
/// attribute.
pub const AUDIT_CFG: &str = "pigeon_keys_audit";

/// `rand` items that are or build a `ThreadRng`, named anywhere outside
/// [`CRYPTO_CRATE`] (ADR 0001 rule 9: `ThreadRng` panics when an OS reseed
/// fails and is not reseeded after fork). `thread_rng` is the pre-0.9 name
/// of `rand::rng`.
pub const THREAD_RNG_NAMES: &[&str] = &["ThreadRng", "thread_rng"];

/// Functions of `rand` 0.9/0.10 that draw from (or seed from) `ThreadRng`
/// (checked against `rand` 0.10.3 `src/lib.rs`): reported when a path that
/// starts at a `rand` crate name reaches one of them, or a `use` imports one.
pub const THREAD_RNG_FUNCTIONS: &[&str] = &[
    "rng",
    "thread_rng",
    "random",
    "random_iter",
    "random_range",
    "random_bool",
    "random_ratio",
    "fill",
    "make_rng",
];

/// Generators that are not the OS CSPRNG whatever their seed (ADR 0001 rule
/// 9, amendment A3 as extended by PS-146 and PS-236): `SmallRng` is a fast
/// non-crypto generator and `StepRng` (`rand` 0.9 `rngs::mock`, deprecated
/// but public) returns a fixed arithmetic sequence; both are exactly named
/// here; the families are matched by prefix in [`NON_OS_RNG_PREFIXES`].
pub const NON_OS_RNG_NAMES: &[&str] = &["SmallRng", "StepRng"];

/// Prefixes of non-cryptographic generator type names (`Xoshiro256PlusPlus`,
/// `Xoroshiro128Plus`; `rand_pcg`'s `Pcg64`, `Pcg64Mcg`, `Lcg64Xsh32`,
/// `Mcg128Xsl64`; `rand_xorshift`'s `XorShiftRng`).
pub const NON_OS_RNG_PREFIXES: &[&str] = &["Xoshiro", "Xoroshiro", "Pcg", "Lcg", "Mcg", "XorShift"];

/// `SeedableRng` constructors whose seed the guard cannot prove comes from
/// the OS, so they are refused wherever they are called: `seed_from_u64` is
/// deterministic, `from_seed` takes bytes of unknown origin and
/// `deserialize_state` restores a stored state. They are
/// matched by name, not by the type before them, so `StdRng`, every
/// `ChaCha*Rng`, an alias of either and a generic `T: SeedableRng` are all
/// covered. The OS-seeded way is `try_from_rng(&mut SysRng)`
/// (`rand_core` 0.10.1 has no `from_os_rng`).
pub const SEED_CONSTRUCTORS: &[&str] = &["seed_from_u64", "from_seed", "deserialize_state"];

/// `SeedableRng` constructors that seed from another generator: fine only
/// when their argument names an OS source ([`OS_RNG_SOURCE`], exactly `&mut SysRng`).
pub const FROM_RNG_CONSTRUCTORS: &[&str] = &["from_rng", "try_from_rng"];

/// The OS CSPRNG type of `rand` 0.10.3, `rand::rngs::SysRng` (there is no
/// `OsRng` in 0.10). [`crate::randscan`] accepts it only as the exact
/// argument `&mut SysRng` or `&mut rand::rngs::SysRng`, and refuses any
/// definition, alias or binding of the name.
pub const OS_RNG_SOURCE: &str = "SysRng";

/// The OS CSPRNG type of `rand` 0.9, `rand09::rngs::OsRng`: what
/// [`OS_RNG_SOURCE`] is for `pigeon-crypto`, the one crate on `rand` 0.9
/// (ADR 0001 rule 9, amendment A3). Accepted and protected exactly like
/// [`OS_RNG_SOURCE`].
pub const CRYPTO_OS_RNG_SOURCE: &str = "OsRng";

/// The approved draw sites and the functions of each (ADR 0013 section 3.3 and section 3.8 rules 1 and 4).
/// The data live in one file under `keylint/`, which the key-type lint driver reads too: the lexical scans
/// of this crate use the file names and the generator names, the driver uses the functions. The one site is
/// in code: `crates/crypto` `src/random.rs`; the challenge nonce of the node (row 12) draws through
/// `pigeon_crypto::random::node_challenge_nonce`. An entry whose file or name vanishes fails
/// `tests/draw_sites.rs`, so the table cannot go stale.
pub use crate::random_sites::{DRAW_SITES, DrawFunction, DrawSite};

/// The names of the operating system's generator in `rand` 0.9 (`OsRng`) and
/// 0.10 (`SysRng`), including `rand_core`'s own `OsRng`.
pub const OS_GENERATOR_NAMES: &[&str] = &["OsRng", "SysRng"];

/// `SeedableRng` constructors that seed a generator from the operating
/// system without naming `OsRng` or `SysRng`: `from_os_rng` and
/// `try_from_os_rng` (`rand_core` 0.9, so `rand` 0.9) and `from_entropy`
/// (`rand_core` 0.6). They are OS draws that no draw site lists, so they are
/// refused in every non-test file, the sites included (PS-242).
pub const OS_SEEDING_FUNCTIONS: &[&str] = &["from_os_rng", "try_from_os_rng", "from_entropy"];

/// The `getrandom` package, whose crate name and every manifest rename
/// (`getrandom02`, `getrandom03`, `getrandom04`) reach the operating system
/// directly (ADR 0013 section 3.1). No draw site uses it.
pub const GETRANDOM_PACKAGE: &str = "getrandom";

/// The names `file` of `crate_name` may use, or an empty list when it is not
/// an approved draw site. `file` is relative to the crate directory.
#[must_use]
pub fn draw_site_names(crate_name: &str, file: &str) -> &'static [&'static str] {
    DRAW_SITES
        .iter()
        .find(|site| site.crate_name == crate_name && site.file == file)
        .map_or(&[], |site| site.names)
}

/// Package names that `deny.toml` bans as direct dependencies of our crates
/// (PS-146): non-cryptographic generators that must never supply a security
/// value. Three stay allowed below one third-party parent each (see the root
/// `deny.toml`): `fastrand` below `tempfile` (file names), `rand_pcg` below
/// `quinn-proto` and `rand_xorshift` below `proptest`. The others are not in
/// the tree.
pub const BANNED_RNG_PACKAGES: &[&str] = &[
    "fastrand",
    "oorandom",
    "nanorand",
    "rand_pcg",
    "rand_xorshift",
    "rand_xoshiro",
    "rand_isaac",
];

/// The comment, alone on the line before a reported use, that states the
/// value has no security role; a non-empty reason must follow it.
pub const NON_SECURITY_RANDOM_ALLOW: &str = "pigeon-guards: allow(non-security-random):";

/// Identifiers that make a `cfg` predicate platform-specific: any `target_*`
/// key, plus the `unix` and `windows` shorthands.
#[must_use]
pub fn is_platform_cfg_ident(ident: &str) -> bool {
    ident.starts_with("target_") || ident == "unix" || ident == "windows"
}

#[cfg(test)]
mod tests {
    use super::{
        PLATFORM_CRATE, WIN32_CRATE, guarded_lint, is_guarded_group, is_platform_cfg_ident,
        may_have_platform_cfg,
    };

    #[test]
    fn only_platform_and_win32_may_have_platform_cfg() {
        assert!(may_have_platform_cfg(PLATFORM_CRATE) && may_have_platform_cfg(WIN32_CRATE));
        for name in ["pigeon-core", "pigeon-crypto", "pigeon-node", "pigeon-sdk"] {
            assert!(!may_have_platform_cfg(name), "{name}");
        }
        assert!(!may_have_platform_cfg("pigeon-win32-extra"));
        assert!(!may_have_platform_cfg("win32"));
    }

    #[test]
    fn draw_site_names_come_from_the_table_and_nothing_else_is_approved() {
        use super::{DRAW_SITES, draw_site_names};
        assert_eq!(draw_site_names("pigeon-crypto", "src/random.rs"), ["OsRng"]);
        for (crate_name, file) in [
            ("pigeon-node", "src/nonce_source.rs"),
            ("pigeon-crypto", "src/lib.rs"),
            ("pigeon-sdk", "src/random.rs"),
            ("pigeon-sdk", "src/messenger.rs"),
            ("pigeon-node", "src/messenger.rs"),
            ("pigeon-net", "src/nonce_source.rs"),
        ] {
            assert!(
                draw_site_names(crate_name, file).is_empty(),
                "{crate_name} {file}"
            );
        }
        for site in DRAW_SITES {
            assert!(
                site.crate_name.starts_with("pigeon-"),
                "{}",
                site.crate_name
            );
            assert!(
                !site.file.contains('\\') && !site.file.starts_with('/'),
                "{}",
                site.file
            );
            for name in site.names {
                assert!(super::OS_GENERATOR_NAMES.contains(name), "{name}");
            }
        }
    }

    #[test]
    fn platform_cfg_idents() {
        for ident in [
            "target_os",
            "target_arch",
            "target_family",
            "target_env",
            "target_pointer_width",
            "unix",
            "windows",
        ] {
            assert!(is_platform_cfg_ident(ident));
        }
        for ident in ["test", "feature", "debug_assertions", "not", "any", "all"] {
            assert!(!is_platform_cfg_ident(ident));
        }
    }

    #[test]
    fn old_and_hyphenated_lint_names_stand_for_the_lint() {
        for (written, lint) in [
            ("disallowed_types", Some("disallowed_types")),
            ("disallowed_type", Some("disallowed_types")),
            ("disallowed-types", Some("disallowed_types")),
            ("disallowed-type", Some("disallowed_types")),
            ("disallowed_methods", Some("disallowed_methods")),
            ("disallowed_method", Some("disallowed_methods")),
            ("disallowed-methods", Some("disallowed_methods")),
            ("disallowed_names", None),
            ("disallowed_typess", None),
            ("", None),
        ] {
            assert_eq!(guarded_lint(written), lint, "{written}");
        }
        assert!(is_guarded_group("all") && is_guarded_group("style"));
        assert!(!is_guarded_group("pedantic"));
    }
}
