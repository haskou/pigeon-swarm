// SPDX-License-Identifier: AGPL-3.0-only
//! Source scope: the Rust files a member (or a tooling package) holds, and the scans run on each
//! ([`Rule::SourceScope`], plus [`Rule::PlatformCfg`] through [`crate::cfgscan`],
//! [`Rule::SecurityRandom`] through [`crate::randscan`], [`Rule::DrawSite`] through
//! [`crate::drawsite`], [`Rule::RngImpl`] through [`crate::rngimpl`]).
//!
//! The file set is every tracked `*.rs` below the crate directory ([`crate::tracked`]), whether or
//! not a module reaches it: the guard does not follow the module tree (ADR 0004 section 10).
//! A file is test-only when it lies in the crate's `tests/` folder (first path component, byte
//! for byte) or is the root of a `test` target; every other file is non-test, `benches/` and a
//! file reached through `#[cfg(test)] mod x;` included. The in-file `#[cfg(test)]`
//! items are skipped by the scans themselves ([`crate::testcode`]).
//!
//! Kept from the references each file makes ([`crate::srcscan`]): a reference the guard cannot
//! resolve and an `include*` built-in named without `!` are violations (spec 3.16.8: every
//! `include!` shape the guard cannot place is refused); an `include!` of an `OUT_DIR` file in
//! non-test code goes to [`crate::buildcode`]; a build script that references code is a finding.
//! Also kept: a target source outside the crate directory, a tracked symbolic link or gitlink,
//! and a crate without targets or without a tracked Rust file.

use crate::buildcode::{self, OutDirInclude};
use crate::cfgscan;
use crate::clippycfg::{self, EXEMPT_FIXTURE_TREES};
use crate::drawsite;
use crate::error::{Error, FileAction};
use crate::lintcheck;
use crate::metadata::{Member, array_field, string_array_field, string_field};
use crate::randscan;
use crate::report::{Report, Rule};
use crate::rngimpl;
use crate::rules;
use crate::srcscan::{self, FileRef, RefKind, RefTarget, SegmentDirectory};
use crate::tracked::{Entry, EntryKind, Tracked, resolve, within};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What a scan is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanMode {
    /// A member of the root workspace: every source rule runs.
    Member,
    /// A package of a tooling workspace under `tools/`: only the clippy-cfg rule and the
    /// reference checks run. The fixture trees of [`EXEMPT_FIXTURE_TREES`] are not read.
    Tooling,
}

/// Which source checks run on a member.
pub(crate) struct SourceChecks<'a> {
    /// Whether the scan is of a member or of a tooling package.
    pub(crate) mode: ScanMode,
    /// The platform-cfg scan (every member but `pigeon-platform`).
    pub(crate) platform_cfg: bool,
    /// The security-random scan of every member, `pigeon-crypto` included: what it accepts
    /// depends on the member's `rand` series.
    pub(crate) security_random: randscan::Policy<'a>,
    /// The names under which the member reaches the `getrandom` package (the draw-site scan).
    pub(crate) getrandom_names: &'a [String],
    /// The reviewed files whose string literals name the word `clippy` (empty for a workspace that
    /// holds no guard tool).
    pub(crate) reviewed_strings: &'a [crate::clippycfg::ReviewedStrings],
}

/// The scan of one member.
struct CrateScan<'a> {
    member: &'a Member<'a>,
    checks: SourceChecks<'a>,
    report: &'a mut Report,
    /// The directory a shown path is relative to.
    base: PathBuf,
    /// The roots of the `test` targets.
    test_roots: BTreeSet<PathBuf>,
    /// The roots of the `custom-build` targets.
    build_roots: BTreeSet<PathBuf>,
    /// The `include!`s of `OUT_DIR` files in non-test code.
    out_dir_includes: BTreeSet<OutDirInclude>,
}

/// Scans every tracked Rust file of `member`: platform cfg and build probes, and `ThreadRng`
/// randomness in non-test code (each when `checks` says so), and the references each file makes.
pub(crate) fn scan_sources(
    member: &Member<'_>,
    checks: SourceChecks<'_>,
    tracked: &Tracked,
    report: &mut Report,
) -> Result<(), Error> {
    let tooling = checks.mode == ScanMode::Tooling;
    let directory = tracked.relative(&member.directory)?;
    let mut scan = CrateScan {
        member,
        checks,
        report,
        base: if tooling {
            tracked.root().to_owned()
        } else {
            member.directory.clone()
        },
        test_roots: BTreeSet::new(),
        build_roots: BTreeSet::new(),
        out_dir_includes: BTreeSet::new(),
    };
    scan.read_targets()?;
    let exempt: &[&str] = if tooling { EXEMPT_FIXTURE_TREES } else { &[] };
    let files = package_files(tracked, &directory, exempt);
    if files.is_empty() {
        return Err(Error::NoRustFiles {
            crate_name: member.name.to_owned(),
            directory: member.directory.clone(),
        });
    }
    if !tooling {
        report_links(tracked, &directory, member.name, &[], scan.report);
    }
    for entry in &files {
        scan.scan_file(&tracked.root().join(&entry.path))?;
    }
    if tooling {
        return Ok(());
    }
    scan.report.files_scanned += files.len();
    buildcode::check(member, &scan.out_dir_includes, scan.report)
}

/// The tracked Rust files the scan of the package at `directory` reads.
fn package_files<'a>(tracked: &'a Tracked, directory: &'a str, exempt: &[&str]) -> Vec<&'a Entry> {
    tracked
        .under(directory)
        .filter(|entry| entry.is_rust() && !skipped(tracked, directory, &entry.path, exempt))
        .collect()
}

/// Scans every tracked Rust file under `directory` that lies in no exempt fixture tree and that
/// no scan of the tooling `packages` (their directories, relative to the scan root) reads: a file
/// beside a manifest without a package, or in a folder that holds none. The clippy-cfg rule and
/// the reference checks run on it, reported under `label`.
///
/// # Errors
/// If a file cannot be read.
pub(crate) fn scan_loose_files(
    tracked: &Tracked,
    directory: &str,
    packages: &[String],
    reviewed_strings: &[crate::clippycfg::ReviewedStrings],
    (label, report): (&str, &mut Report),
) -> Result<(), Error> {
    let held: BTreeSet<&str> = packages
        .iter()
        .flat_map(|package| package_files(tracked, package, EXEMPT_FIXTURE_TREES))
        .map(|entry| entry.path.as_str())
        .collect();
    let loose = tracked.under(directory).filter(|entry| {
        entry.is_rust()
            && !held.contains(entry.path.as_str())
            && !EXEMPT_FIXTURE_TREES
                .iter()
                .any(|tree| within(&entry.path, tree))
    });
    for entry in loose {
        let path = tracked.root().join(&entry.path);
        let src = std::fs::read_to_string(&path)
            .map_err(|source| Error::io(FileAction::Read, &path, source))?;
        clippycfg::check_source(
            reviewed_strings,
            label,
            &entry.path,
            &src,
            (false, true),
            report,
        );
        report.clippy_cfg_files_checked += 1;
        let found = srcscan::scan(&src);
        for detail in builtin_name_uses(&entry.path, &found) {
            report.push(Rule::SourceScope, label, detail);
        }
        for file_ref in &found.refs {
            if let RefTarget::Unresolvable(reason) = &file_ref.target {
                let at = format!("{}:{}: {}", entry.path, file_ref.line, file_ref.kind.name());
                report.push(Rule::SourceScope, label, format!("{at}: {reason}"));
            }
        }
    }
    Ok(())
}

/// The violations of the renamed or re-exported `include*` built-ins a file names without `!`.
fn builtin_name_uses<'a>(
    shown: &'a str,
    found: &'a srcscan::FileScan,
) -> impl Iterator<Item = String> + 'a {
    found.builtin_name_uses.iter().map(move |name_use| {
        format!(
            "{shown}:{}: `{}` named without `!` (a renamed or re-exported built-in reads files the guard cannot follow; call `{}!` directly)",
            name_use.line, name_use.name, name_use.name
        )
    })
}

/// Whether the tooling scan leaves `path` of the package at `directory` to another scan: it lies
/// in an exempt fixture tree or in a package of its own.
fn skipped(tracked: &Tracked, directory: &str, path: &str, exempt: &[&str]) -> bool {
    exempt.iter().any(|tree| within(path, tree))
        || (!exempt.is_empty() && tracked.in_nested_package(directory, path))
}

/// Reports every tracked symbolic link and gitlink below `directory` outside the `exempt` trees
/// under `label`: the guard does not follow a link and cannot see the files of a gitlink.
pub(crate) fn report_links(
    tracked: &Tracked,
    directory: &str,
    label: &str,
    exempt: &[&str],
    report: &mut Report,
) {
    for Entry { path, kind } in tracked.under(directory) {
        let what = match kind {
            EntryKind::File => continue,
            EntryKind::Symlink => "a tracked symbolic link (the guard does not follow links)",
            EntryKind::Gitlink => {
                "a tracked gitlink (the guard cannot see files of another repository)"
            }
        };
        if !exempt.iter().any(|tree| within(path, tree)) {
            report.push(Rule::SourceScope, label, format!("{path}: {what}"));
        }
    }
}

impl CrateScan<'_> {
    fn violation(&mut self, detail: String) {
        self.report
            .push(Rule::SourceScope, self.member.name, detail);
    }

    /// Records the test and build-script roots; a root outside the crate is a violation.
    fn read_targets(&mut self) -> Result<(), Error> {
        let targets = array_field(self.member.package, "targets")?;
        if targets.is_empty() {
            return Err(Error::NoTargets {
                crate_name: self.member.name.to_owned(),
            });
        }
        for target in targets {
            let source = string_field(target, "src_path")?;
            let name = string_field(target, "name")?;
            let kinds = string_array_field(target, "kind")?;
            let path = resolve(Path::new(source));
            if !path.starts_with(&self.member.directory) {
                let kinds = kinds.join(", ");
                self.violation(format!(
                    "target `{name}` ({kinds}) has its source {source} outside the crate directory"
                ));
                continue;
            }
            if kinds.contains(&"custom-build") {
                self.build_roots.insert(path.clone());
            }
            if kinds.contains(&"test") {
                self.test_roots.insert(path);
            }
        }
        Ok(())
    }

    /// Whether `path` is test code by where it lies: the root of a `test` target, or below the
    /// crate's `tests/` folder.
    fn is_test_only(&self, path: &Path) -> bool {
        self.test_roots.contains(path)
            || path
                .strip_prefix(&self.member.directory)
                .ok()
                .and_then(|relative| relative.components().next())
                .is_some_and(|first| first.as_os_str() == "tests")
    }

    fn scan_file(&mut self, path: &Path) -> Result<(), Error> {
        let src = std::fs::read_to_string(path)
            .map_err(|source| Error::io(FileAction::Read, path, source))?;
        let shown = path
            .strip_prefix(&self.base)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let build_script = self.build_roots.contains(path);
        let test_only = self.is_test_only(path);
        let tooling = self.checks.mode == ScanMode::Tooling;
        if !tooling {
            lintcheck::check_source(self.member.name, &shown, &src, self.report);
        }
        clippycfg::check_source(
            self.checks.reviewed_strings,
            self.member.name,
            &shown,
            &src,
            (build_script, tooling),
            self.report,
        );
        self.report.clippy_cfg_files_checked += 1;
        if self.checks.platform_cfg && !tooling {
            self.platform_cfgs(&shown, &src);
        }
        if !test_only && !tooling {
            self.non_test_scans(&shown, &src);
        }
        let found = srcscan::scan(&src);
        for detail in builtin_name_uses(&shown, &found) {
            self.violation(detail);
        }
        for file_ref in &found.refs {
            self.reference((build_script, test_only), &shown, file_ref);
        }
        Ok(())
    }

    /// The scans of one non-test file: security random, draw sites and generator impls.
    fn non_test_scans(&mut self, shown: &str, src: &str) {
        let name = self.member.name;
        for finding in randscan::findings(src, &self.checks.security_random) {
            self.report.push(
                Rule::SecurityRandom,
                name,
                format!("{shown}:{}: {}", finding.line, finding.detail),
            );
        }
        let allowed = rules::draw_site_names(name, shown);
        for finding in drawsite::findings(src, allowed, self.checks.getrandom_names) {
            self.report.push(
                Rule::DrawSite,
                name,
                format!("{shown}:{}: {}", finding.line, finding.detail),
            );
        }
        let allowed = rngimpl::allowed_rng_impls(name, shown);
        for finding in rngimpl::findings(src, allowed) {
            self.report.push(
                Rule::RngImpl,
                name,
                format!("{shown}:{}: {}", finding.line, finding.detail),
            );
        }
    }

    fn platform_cfgs(&mut self, shown: &str, src: &str) {
        for hit in cfgscan::platform_cfgs(src) {
            self.report.push(
                Rule::PlatformCfg,
                self.member.name,
                format!(
                    "{shown}:{}: platform cfg `{}` (spec §2.2: platform differences go in {})",
                    hit.line,
                    hit.text,
                    rules::PLATFORM_CRATE
                ),
            );
        }
        for hit in cfgscan::build_probes(src) {
            self.report.push(
                Rule::PlatformCfg,
                self.member.name,
                format!(
                    "{shown}:{}: build-time platform probe `{}` (reads the target or emits rustc-cfg; spec §2.2: only {})",
                    hit.line,
                    hit.text,
                    rules::PLATFORM_CRATE
                ),
            );
        }
    }

    /// Checks one reference of a file: an `include!` of `OUT_DIR` Rust is noted for
    /// [`Rule::GeneratedCode`] (`include_str!` and `include_bytes!` are data), code referenced
    /// from a build script is a finding, and a reference the guard cannot place is a violation.
    fn reference(&mut self, file: (bool, bool), shown: &str, file_ref: &FileRef) {
        let (build_script, test_only) = file;
        if let RefTarget::OutDir(generated) = &file_ref.target
            && file_ref.kind == RefKind::Include
            && !test_only
            && !file_ref.test_only
        {
            self.out_dir_includes.insert(OutDirInclude {
                file: shown.to_owned(),
                line: file_ref.line,
                generated: generated.clone(),
            });
        }
        if build_script && file_ref.kind.is_code() {
            clippycfg::check_build_script_reference(
                self.member.name,
                shown,
                file_ref.line,
                file_ref.kind.name(),
                self.report,
            );
        }
        let at = format!("{shown}:{}: {}", file_ref.line, file_ref.kind.name());
        if let RefTarget::Unresolvable(reason) = &file_ref.target {
            self.violation(format!("{at}: {reason}"));
        } else if matches!(file_ref.kind, RefKind::Module | RefKind::PathModule)
            && file_ref
                .scope
                .segments
                .iter()
                .any(|segment| matches!(segment.directory, SegmentDirectory::Unresolvable(_)))
        {
            self.violation(format!(
                "{at}: inside an inline module whose `#[path]` is not a string literal, so the guard cannot place the module"
            ));
        }
    }
}
