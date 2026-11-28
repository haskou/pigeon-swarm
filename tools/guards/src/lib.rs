// SPDX-License-Identifier: AGPL-3.0-only
//! Architecture guards for spec §2.2, checked in CI (`just guards`).
//!
//! Reads `cargo metadata --no-deps` and `Cargo.lock` for one workspace and
//! reports the rules below. The dependency-policy rules (direction, dev-only edges, path and
//! local packages, crypto and codec libraries, the `rand` series, renames, target-specific
//! dependencies, the transitive toolkit walk, the manifest lints of the Win32 leaf and the cargo
//! configuration of the tree) are `metadata_check.py` of this crate, which the binary runs after
//! these rules (ADR 0004 sections 3, 6, 9, 11); cargo-deny holds the rest (`deny.toml`).
//! - [`Rule::PlatformCfg`]: in every member except `pigeon-platform` and `pigeon-win32`, a
//!   platform `cfg` in its Rust sources or a build script that reads the target platform or
//!   emits `rustc-cfg` (the target-specific dependencies of the manifest are the metadata check);
//! - [`Rule::PlatformTestSupport`]: a `pigeon-platform` entry that enables
//!   its `test-support` feature (directly, through a platform feature that
//!   enables it, through `default`, or by a feature forward) in any kind
//!   but `[dev-dependencies]`, see [`testsupport`];
//! - [`Rule::CryptoTestSupport`]: a `pigeon-crypto` entry that enables its
//!   `test-support` feature (the test-only constructors, PS-611) in any kind
//!   but `[dev-dependencies]`, by the same four ways, see [`testsupport`];
//! - [`Rule::SdkTestSupport`]: a `pigeon-sdk` entry that enables its
//!   `test-support` feature (the device-key accessor of the integration
//!   tests) in any kind but `[dev-dependencies]`, by the same four ways, see
//!   [`testsupport`];
//! - [`Rule::SecurityRandom`]: in every crate, `pigeon-crypto` included
//!   (PS-236), non-test code that draws from `ThreadRng` (`rand::rng()`,
//!   `rand::random()`, `ThreadRng`, …), or from `SmallRng`, `Xoshiro*` or a
//!   `StdRng`/`ChaCha*Rng` seeded from a non-OS source (PS-146), without an
//!   allow comment stating the value has no security role (none is accepted
//!   in `pigeon-crypto`; ADR 0001 rule 9; see [`randscan`]);
//! - [`Rule::DrawSite`]: in non-test code of every crate, the OS generator
//!   (`OsRng`, `SysRng`) named outside the draw sites ADR 0013 section 3.3
//!   approves ([`rules::DRAW_SITES`]), or the `getrandom` crate named anywhere,
//!   under its own name or a manifest rename (PS-242; see [`drawsite`]);
//! - [`Rule::RngImpl`]: in non-test code of every crate, an `impl` of a
//!   random-number-generator trait (`RngCore`, `TryRngCore`, `CryptoRng`,
//!   `TryCryptoRng`, `SeedableRng`, `BlockRngCore` and the `rand_core` 0.10
//!   names, see [`rngimpl::RNG_TRAIT_NAMES`]) outside the files the ADRs
//!   approve ([`rngimpl::RNG_IMPL_SITES`]), a rename of such a trait, or an
//!   `impl` whose trait the guard cannot read (PS-243; see [`rngimpl`]);
//! - [`Rule::MacroRng`]: a procedural-macro package that has `rand_core` in its
//!   own dependency closure, inside the closure of a workspace member and not
//!   in [`macrorng::APPROVED_MACRO_PACKAGES`]: a dependency macro can write an
//!   `impl` of a generator trait that the source scan never reads (PS-376,
//!   ADR 0013 section 3.8 rule 8; the kinds come from `cargo metadata`, see
//!   [`macrorng`] and [`packagekinds`]);
//! - [`Rule::GeneratedCode`]: a member that pulls Rust out of its build
//!   script's `OUT_DIR` with `include!` and is not listed in
//!   [`buildcode::APPROVED_BUILD_SCRIPTS`], or a listed row that no longer
//!   matches (PS-376, ADR 0013 section 3.8 rule 8; see [`buildcode`]);
//! - [`Rule::SourceScope`]: a target source outside the crate directory, a reference the guard
//!   cannot resolve, an `include*` builtin named without `!` (renamed or re-exported), or a
//!   tracked symbolic link or gitlink (not followed); the scans read every tracked `*.rs` of each
//!   crate, see [`scope`] and [`tracked`];
//! - [`Rule::LintSuppression`]: a suppression of the `disallowed_methods` /
//!   `disallowed_types` clippy lints, or of a group that contains them
//!   (`clippy::all`, `clippy::style`, `warnings`), outside the `kdf` module of
//!   `pigeon-crypto` (the `disallowed_types` list only) and `SystemClock` of
//!   `pigeon-platform`: `allow`,
//!   `expect` and `warn` attributes (outer, inner, in `cfg_attr`), `[lints]`
//!   tables of any manifest, `-A`/`-W`/`--force-warn` flags, and every
//!   `cap-lints` word not followed by `forbid`, in the `justfile`, cargo config,
//!   `./dev`, every `Dockerfile` and the scripts under `tools/dev`,
//!   `tools/dev/wasm` and `tools/guards/keylint`; old and hyphenated lint names
//!   count; the negative-control feature of `pigeon-crypto` may not be enabled
//!   outside its own test (PS-098; see [`lintscan`], [`lintconfig`] and
//!   [`lintflags`]);
//! - [`Rule::ClippyBans`]: a member's `clippy.toml` that differs from the shared
//!   ban list `tools/guards/clippy-bans.toml` (missing, changed or extra
//!   shared entry, `allow-invalid`, missing root key or crate marker), a list
//!   entry that is a type alias, starts with a Cargo rename key or names an
//!   unlocked package, or a pinned package locked at a version the reviewed
//!   pin table does not list; runs where the workspace holds the guard tool
//!   (PS-748, ADR 0004 "Adding a crate", ADR 0012 section 2.8 condition 10;
//!   see [`clippybans`]);
//! - [`Rule::ClippyCfg`]: the `clippy` cfg atom, which only a clippy run sets, anywhere it could make
//!   the code clippy reads differ from the code the product builds: the identifier `clippy` in
//!   Rust source outside a lint path (`cfg`, `cfg_attr`, `cfg!`, macro arguments, `r#clippy`), a
//!   build script that names it, a manifest `cfg(…)` that names it, and a build script without a
//!   reviewed digest; in every member and every tooling crate under `tools/` (PS-845, SL-PS833
//!   follow-up 1; see [`clippycfg`]);
//!
//! Only workspace members are scanned: `--no-deps` lists exactly those, so
//! spikes and `tools/` (excluded from the root workspace) are never read.
//! Every dependency kind (normal, build, dev) and every target counts.
//! See [`cfgscan`] and [`srcscan`] for what a lexical scan cannot see (in
//! particular, a macro from a dependency can emit `#[path]` or `include!`
//! that the guard never reads, because it reads only the crate's own sources
//! and does not expand macros).

pub mod buildcode;
pub mod cfgscan;
pub mod clippybans;
pub mod clippycfg;
pub mod drawsite;
pub mod error;
pub mod lexer;
pub mod lintconfig;
pub mod lintflags;
pub mod lintscan;
pub mod lockfile;
pub mod macrorng;
pub mod packagekinds;
#[path = "../keylint/support/src/pinned_sites.rs"]
pub mod pinned_sites;
#[path = "../keylint/support/src/random_sites.rs"]
pub mod random_sites;
pub mod randscan;
pub mod report;
pub mod rngimpl;
pub mod rules;
pub mod srcscan;
pub mod suppression_sites;
pub mod testcode;

mod closure;
mod deps;
#[cfg(test)]
#[path = "../tests/support/git_tree.rs"]
mod git_tree;
mod lintcheck;
mod metadata;
mod scope;
mod testsupport;
mod tracked;

pub use error::{Error, FileAction};
pub use packagekinds::DependencyMetadata;
pub use report::{Options, Report, Rule, Violation};

use metadata::{Member, array_field};
use serde_json::Value;
use std::path::Path;
use tracked::Tracked;

/// Runs `cargo metadata --no-deps` for `manifest_path` and checks it.
///
/// # Errors
/// If `cargo metadata` fails or its output is not as expected, or any
/// reason of [`check_metadata`].
pub fn check_workspace(manifest_path: &Path, options: &Options) -> Result<Report, Error> {
    check_metadata(&metadata::cargo_metadata(manifest_path)?, options)
}

/// Checks already-parsed `cargo metadata --no-deps` output, reading the
/// workspace's `Cargo.lock` and every member's sources from disk.
///
/// # Errors
/// If the metadata is malformed (missing or mistyped fields, a member
/// without a package entry, duplicate members), has no members, a member has
/// no targets or no Rust file, `Cargo.lock` is missing, malformed or does
/// not list a member, or a source file cannot be read.
pub fn check_metadata(metadata: &Value, options: &Options) -> Result<Report, Error> {
    let members = metadata::members(metadata)?;
    let mut report = Report {
        members: members
            .iter()
            .map(|member| member.name.to_owned())
            .collect(),
        ..Report::default()
    };
    report.members.sort();
    let workspace_root = lintcheck::workspace_root(metadata)?;
    let tracked = Tracked::list(workspace_root)?;
    for member in &members {
        check_member(member, &members, (workspace_root, &tracked), &mut report)?;
    }
    macrorng::check(
        workspace_root,
        &members,
        &options.dependency_metadata,
        &mut report,
    )?;
    report.lint_files_checked =
        lintcheck::check_configuration(workspace_root, &members, &mut report)?;
    report.clippy_configs_checked = clippybans::check(workspace_root, &members, &mut report)?;
    report.clippy_cfg_files_checked +=
        clippycfg::check_tooling(workspace_root, &members, &tracked, &mut report)?;
    report.finish();
    Ok(report)
}

fn check_member(
    member: &Member<'_>,
    members: &[Member<'_>],
    (workspace_root, tracked): (&Path, &Tracked),
    report: &mut Report,
) -> Result<(), Error> {
    let may_have_cfg = rules::may_have_platform_cfg(member.name);
    let guarded = testsupport::guarded_crates()
        .map(|guarded| Ok((guarded, testsupport::enabling_features(members, guarded)?)))
        .collect::<Result<Vec<_>, Error>>()?;
    for (guarded, enabling) in &guarded {
        testsupport::check_forwarding(member, guarded, enabling, report)?;
    }
    for dependency in array_field(member.package, "dependencies")? {
        report.deps_checked += 1;
        for (guarded, enabling) in &guarded {
            testsupport::check_dependency(member.name, dependency, guarded, enabling, report)?;
        }
    }
    let rand_names = deps::rand_crate_names(member)?;
    let security_random = if member.name == rules::CRYPTO_CRATE {
        randscan::Policy::crypto(&rand_names)
    } else {
        randscan::Policy::product(&rand_names)
    };
    let getrandom_names = deps::package_names(member, rules::GETRANDOM_PACKAGE)?;
    let checks = scope::SourceChecks {
        mode: scope::ScanMode::Member,
        platform_cfg: !may_have_cfg,
        security_random,
        getrandom_names: &getrandom_names,
        reviewed_strings: clippycfg::reviewed_strings_of(workspace_root),
    };
    scope::scan_sources(member, checks, tracked, report)
}

#[cfg(test)]
mod tests;
