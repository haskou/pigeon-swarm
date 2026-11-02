// SPDX-License-Identifier: AGPL-3.0-only
//! What a guard run reports: the rules, each violation, and the counts that
//! prove the run looked at something.

use crate::packagekinds::DependencyMetadata;
use std::collections::BTreeSet;
use std::fmt;

/// Which rule a violation breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// Internal dependency against spec §2.2.
    Direction,
    /// Path dependency on a crate outside the workspace.
    PathDep,
    /// A source-less package in `Cargo.lock` that is not a workspace member
    /// (a local crate reached through a path dependency, `[patch]` or
    /// `[replace]`).
    LocalPackage,
    /// Cryptographic library outside `pigeon-crypto`.
    Crypto,
    /// An image-codec library (`png`, `image-webp`, `zune-*`, …) as a direct
    /// dependency of a crate other than `pigeon-image` (ADR 0017 section 4).
    CodecDependency,
    /// Platform `cfg` outside `pigeon-platform` and `pigeon-win32`.
    PlatformCfg,
    /// A compiled or included file outside the crate directory, one the
    /// guard cannot locate, or one that does not exist.
    SourceScope,
    /// `pigeon-crypto` names a `rand` other than 0.9 (ADR 0001 rule 9).
    CryptoRand,
    /// A crate other than `pigeon-crypto` names a `rand` outside the 0.10
    /// series, e.g. the 0.9 of the workspace key `rand09`, which only
    /// `pigeon-crypto` may name (ADR 0001 rule 9, amendment A3).
    Rand09OutsideCrypto,
    /// `pigeon-crypto` renames a dependency (`alias = { package = … }`)
    /// other than the allowed ones: its public-inventory test finds libsignal
    /// by name, which an alias would hide.
    CryptoRename,
    /// In any crate (`pigeon-crypto` too, PS-236), non-test code draws from
    /// `ThreadRng` (`rand::rng()`, `rand::random()`, `ThreadRng`, …), or from
    /// `SmallRng`, `Xoshiro*` or a `StdRng`/`ChaCha*Rng` seeded from a non-OS
    /// source, without a comment stating the value has no security role, or
    /// such a comment is malformed, unused, or written in `pigeon-crypto`,
    /// which accepts none (ADR 0001 rule 9).
    SecurityRandom,
    /// A `pigeon-platform` test double (`FixedClock`, `ManualClock`) is
    /// enabled through the `test-support` feature outside
    /// `[dev-dependencies]`, so a product build would compile it.
    PlatformTestSupport,
    /// A `pigeon-crypto` test-only constructor
    /// (`TemporaryIdentity::generate_with_registration_id`) is compiled through
    /// the `test-support` feature enabled outside `[dev-dependencies]`, so a
    /// product build would carry it (PS-611).
    CryptoTestSupport,
    /// A cryptographic toolkit (`openssl*`, `aws-lc*`, `ring`, …) in the
    /// resolved dependency closure of a crate other than `pigeon-crypto`,
    /// outside the entries of `tools/guards/crypto-exceptions.txt`, or a
    /// feature of an entry enabled by a crate that has no entry of its own
    /// (ADR 0004 section 6, PS-237).
    TransitiveCrypto,
    /// The operating system's generator (`OsRng`, `SysRng`) named outside the
    /// draw sites ADR 0013 section 3.3 approves, or the `getrandom` crate
    /// named anywhere (PS-242); see [`crate::drawsite`].
    DrawSite,
    /// Non-test code implements a random-number-generator trait (`RngCore`,
    /// `CryptoRng`, `SeedableRng`, `TryRng`, …) by hand, outside the files
    /// the ADRs approve, or renames such a trait, or writes an `impl` whose
    /// trait the guard cannot read (PS-243, ADR 0013 sections 3.1 and 3.6);
    /// see [`crate::rngimpl`].
    RngImpl,
    /// A procedural-macro package with `rand_core` in its own dependency
    /// closure is in the closure of a workspace member and is not in
    /// `APPROVED_MACRO_PACKAGES` (PS-376, ADR 0013 section 3.8 rule 8); see
    /// [`crate::macrorng`].
    MacroRng,
    /// A member has a build script that `APPROVED_BUILD_SCRIPTS` does not list,
    /// or includes Rust from its build script's `OUT_DIR` that the row does
    /// not approve (PS-376, ADR 0013 section 3.8 rule 8); see
    /// [`crate::buildcode`].
    GeneratedCode,
    /// Unknown or missing workspace member.
    Membership,
    /// A suppression of the `disallowed_methods` / `disallowed_types` lints
    /// (or of a group that contains them) outside the places that may hold
    /// one, in Rust source, a `[lints]` table or a compiler flag (ADR 0002
    /// section 2.4, PS-098); see [`crate::lintscan`].
    LintSuppression,
    /// A non-test Rust file over the line limit of the handbook ("Readability
    /// and maintainability"); see [`crate::filesize`].
    FileSize,
    /// A member's `clippy.toml` differs from the shared ban list
    /// `tools/guards/clippy-bans.toml` (a missing, changed or extra shared
    /// entry, `allow-invalid`, a missing root key or crate marker), the list
    /// holds a type alias, a Cargo rename key or a package that is not locked,
    /// or a pinned package is locked at a version the reviewed pin table does
    /// not list (PS-748, ADR 0012 section 2.8 condition 10); see
    /// [`crate::clippybans`].
    ClippyBans,
    /// Something in the repository depends on the `clippy` cfg atom, which only a clippy run sets:
    /// the identifier in Rust source outside a lint path, a build script that names it, a manifest
    /// `cfg(…)` that names it, or a build script without a reviewed digest (PS-845); see
    /// [`crate::clippycfg`].
    ClippyCfg,
    /// `unsafe_code` is not `forbid` everywhere but in the Win32 leaf: the root table lowers
    /// it, a member but the leaf has a lints table of its own, the leaf's table differs
    /// from the workspace one by more than the ADR names, or the leaf's `windows-sys`
    /// features are not the closed list (PS-879, ADR 0004 section 11); see
    /// [`crate::unsafeleaf`].
    UnsafeLeaf,
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Rule::Direction => "direction",
            Rule::PathDep => "path-dep",
            Rule::LocalPackage => "local-package",
            Rule::Crypto => "crypto",
            Rule::CodecDependency => "codec-dependency",
            Rule::PlatformCfg => "platform-cfg",
            Rule::SourceScope => "source-scope",
            Rule::CryptoRand => "crypto-rand",
            Rule::Rand09OutsideCrypto => "rand09-outside-crypto",
            Rule::CryptoRename => "crypto-rename",
            Rule::SecurityRandom => "security-random",
            Rule::PlatformTestSupport => "platform-test-support",
            Rule::CryptoTestSupport => "crypto-test-support",
            Rule::TransitiveCrypto => "transitive-crypto",
            Rule::DrawSite => "draw-site",
            Rule::RngImpl => "rng-impl",
            Rule::MacroRng => "macro-rng",
            Rule::GeneratedCode => "generated-code",
            Rule::Membership => "membership",
            Rule::LintSuppression => "lint-suppression",
            Rule::FileSize => "file-size",
            Rule::ClippyBans => "clippy-bans",
            Rule::ClippyCfg => "clippy-cfg",
            Rule::UnsafeLeaf => "unsafe-leaf",
        })
    }
}

/// One broken rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The rule.
    pub rule: Rule,
    /// The crate that breaks it: a workspace member, or for
    /// [`Rule::LocalPackage`] the local package of `Cargo.lock`.
    pub crate_name: String,
    /// What exactly is wrong.
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "[{}] {}: {}",
            self.rule, self.crate_name, self.detail
        )
    }
}

/// Options for [`crate::check_workspace`].
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Fail when a crate of [`crate::rules::ALLOWED_EDGES`] is not a member
    /// (used for the real workspace; fixtures hold only the crates they
    /// need).
    pub require_all_members: bool,
    /// Where the macro-rng rule reads the kinds of dependency packages from
    /// (PS-376); `cargo metadata` by default.
    pub dependency_metadata: DependencyMetadata,
}

/// What a run looked at, so a pass is never vacuous.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Workspace members checked, sorted.
    pub members: Vec<String>,
    /// Direct dependencies checked (all members, all kinds).
    pub deps_checked: usize,
    /// Packages of `Cargo.lock` checked.
    pub locked_packages_checked: usize,
    /// Distinct Rust files scanned, over all members.
    pub files_scanned: usize,
    /// Manifests and build files read by the lint-suppression rule (the
    /// workspace manifest, every member manifest, the `justfile`, cargo
    /// config files and CI scripts that exist).
    pub lint_files_checked: usize,
    /// Packages visited by the transitive-crypto walk, over all non-crypto
    /// members (each member counts its own closure).
    pub closure_packages_checked: usize,
    /// Files whose non-test lines were counted by the file-size rule (0 when
    /// the rule did not run).
    pub files_sized: usize,
    /// `clippy.toml` files compared with the ban list (the root file and one
    /// per member; 0 when the workspace holds no guard tool, so the rule did
    /// not run).
    pub clippy_configs_checked: usize,
    /// Rust files and manifests read by the clippy-cfg rule (PS-845): every source file of every
    /// member, and the files of the tooling crates under `tools/`.
    pub clippy_cfg_files_checked: usize,
    /// Generated clippy blocks (PS-771) that ban nothing yet (`applies-to =
    /// "none"`); they are never counted as coverage.
    pub generated_blocks_staged: usize,
    /// Generated clippy blocks that reach the members' `clippy.toml`.
    pub generated_blocks_applied: usize,
    /// Distinct packages inside a member closure that reach `rand_core`, whose
    /// kind the macro-rng rule looked at (0 means it needed no cargo).
    pub macro_candidates_checked: usize,
    /// The approved-list rows the run used, as `rule: key` (for
    /// [`crate::macrorng::approval_key`] and
    /// [`crate::buildcode::script_key`], [`crate::buildcode::file_key`]): a row the real workspace no
    /// longer uses is stale, which `tests/approved_lists.rs` fails on.
    pub approvals_used: BTreeSet<String>,
    /// Everything that failed, sorted, without duplicates.
    pub violations: Vec<Violation>,
}

impl Report {
    /// Records a violation of `rule` by `crate_name`.
    pub(crate) fn push(&mut self, rule: Rule, crate_name: &str, detail: String) {
        self.violations.push(Violation {
            rule,
            crate_name: crate_name.to_owned(),
            detail,
        });
    }

    /// Sorts the violations and drops exact duplicates (a file reached
    /// twice reports its problems once).
    pub fn finish(&mut self) {
        self.violations.sort_by(|a, b| {
            (a.rule, &a.crate_name, &a.detail).cmp(&(b.rule, &b.crate_name, &b.detail))
        });
        self.violations.dedup();
    }
}
