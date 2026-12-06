// SPDX-License-Identifier: AGPL-3.0-only
//! What a guard run reports: the rules, each violation, and the counts that
//! prove the run looked at something.

use crate::packagekinds::DependencyMetadata;
use std::collections::BTreeSet;
use std::fmt;

/// Which rule a violation breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// Platform `cfg` outside `pigeon-platform`, `pigeon-win32` and `pigeon-darwin`.
    PlatformCfg,
    /// A reference the guard cannot place (an `include!` shape it cannot resolve, an `include*`
    /// built-in named without `!`), a target source outside the crate directory, a tracked
    /// symbolic link or gitlink, or a crate without targets or tracked Rust files. What the
    /// tracked-file walk does not follow is row 6 of ADR 0029.
    SourceScope,
    /// In any crate (`pigeon-crypto` too), non-test code draws from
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
    /// product build would carry it.
    CryptoTestSupport,
    /// A `pigeon-sdk` test-only accessor (`Profile::device_key_for_test`, the
    /// device signing key) is compiled through the `test-support` feature
    /// enabled outside `[dev-dependencies]`, so a product build would carry it.
    SdkTestSupport,
    /// A `pigeon-darwin` test-only function (`test_support::try_attach`, a
    /// `ptrace` attach, and the port-guard violation) is compiled through the
    /// `test-support` feature enabled outside `[dev-dependencies]`, so a
    /// product build would carry it.
    DarwinTestSupport,
    /// The operating system's generator (`OsRng`, `SysRng`) named outside the
    /// draw sites ADR 0013 section 3.3 approves, or the `getrandom` crate
    /// named anywhere; see [`crate::drawsite`].
    DrawSite,
    /// Non-test code implements a random-number-generator trait (`RngCore`,
    /// `CryptoRng`, `SeedableRng`, `TryRng`, …) by hand, outside the files
    /// the ADRs approve, or renames such a trait, or writes an `impl` whose
    /// trait the guard cannot read (ADR 0013 sections 3.1 and 3.6);
    /// see [`crate::rngimpl`].
    RngImpl,
    /// A procedural-macro package with `rand_core` in its own dependency
    /// closure is in the closure of a workspace member and is not in
    /// `APPROVED_MACRO_PACKAGES` (ADR 0013 section 3.8 rule 8); see
    /// [`crate::macrorng`].
    MacroRng,
    /// A member has a build script that `APPROVED_BUILD_SCRIPTS` does not list,
    /// or includes Rust from its build script's `OUT_DIR` that the row does
    /// not approve (ADR 0013 section 3.8 rule 8); see
    /// [`crate::buildcode`].
    GeneratedCode,
    /// A suppression of the `disallowed_methods` / `disallowed_types` lints
    /// (or of a group that contains them) outside the places that may hold
    /// one, in Rust source or a `[lints]` table (ADR 0002 section 2.4); see
    /// [`crate::lintscan`].
    LintSuppression,
    /// A member's `clippy.toml` differs from the shared ban list
    /// `tools/guards/clippy-bans.toml` (a missing, changed or extra shared
    /// entry, `allow-invalid`, a missing root key or crate marker), the list
    /// holds a type alias, a Cargo rename key or a package that is not locked,
    /// or a pinned package is locked at a version the reviewed pin table does
    /// not list (ADR 0012 section 2.8 condition 10); see
    /// [`crate::clippybans`].
    ClippyBans,
    /// Something in the repository depends on the `clippy` cfg atom, which only a clippy run sets:
    /// the identifier inside an attribute or a cfg macro of Rust source, a manifest `cfg(…)` that
    /// names it, a `.cargo` entry, or a build script or tooling lock without a reviewed digest; see
    /// [`crate::clippycfg`].
    ClippyCfg,
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Rule::PlatformCfg => "platform-cfg",
            Rule::SourceScope => "source-scope",
            Rule::SecurityRandom => "security-random",
            Rule::PlatformTestSupport => "platform-test-support",
            Rule::CryptoTestSupport => "crypto-test-support",
            Rule::SdkTestSupport => "sdk-test-support",
            Rule::DarwinTestSupport => "darwin-test-support",
            Rule::DrawSite => "draw-site",
            Rule::RngImpl => "rng-impl",
            Rule::MacroRng => "macro-rng",
            Rule::GeneratedCode => "generated-code",
            Rule::LintSuppression => "lint-suppression",
            Rule::ClippyBans => "clippy-bans",
            Rule::ClippyCfg => "clippy-cfg",
        })
    }
}

/// One broken rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The rule.
    pub rule: Rule,
    /// The crate that breaks it: a workspace member.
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
    /// Where the macro-rng rule reads the kinds of dependency packages from;
    /// `cargo metadata` by default.
    pub dependency_metadata: DependencyMetadata,
}

/// What a run looked at, so a pass is never vacuous.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Workspace members checked, sorted.
    pub members: Vec<String>,
    /// Direct dependencies checked (all members, all kinds).
    pub deps_checked: usize,
    /// Distinct Rust files scanned, over all members.
    pub files_scanned: usize,
    /// Manifests read by the lint-suppression rule (the workspace manifest
    /// and every member manifest).
    pub lint_files_checked: usize,
    /// `clippy.toml` files compared with the ban list (the root file and one
    /// per member; 0 when the workspace holds no guard tool, so the rule did
    /// not run).
    pub clippy_configs_checked: usize,
    /// Rust files and manifests read by the clippy-cfg rule: every source file of every member, and
    /// the tracked Rust files under `tools/` and the manifests outside the members.
    pub clippy_cfg_files_checked: usize,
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
