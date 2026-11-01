// SPDX-License-Identifier: AGPL-3.0-only
//! Source scope: which Rust files a member compiles, and the scans run on
//! each ([`Rule::SourceScope`], plus [`Rule::PlatformCfg`] through
//! [`crate::cfgscan`] and [`Rule::SecurityRandom`] through
//! [`crate::randscan`], [`Rule::DrawSite`] through [`crate::drawsite`],
//! [`Rule::RngImpl`] through [`crate::rngimpl`]).
//!
//! A file is test-only when it is the root of a `test` target, lies under
//! the crate's `tests/` directory, or is reached only through a reference
//! under `#[cfg(test)]` (`#[cfg(test)] mod tests;`); the security-random
//! scan skips those files. A file reached both ways is scanned as normal
//! code.
//!
//! The guard follows the module tree from every target root the way rustc
//! does (`rustc_expand/src/module.rs`, checked against rustc 1.99.1 with
//! probe crates):
//! - a crate root, a `mod.rs`, and a file reached through `#[path]` or
//!   `include!` own their directory: `mod name;` there looks for
//!   `<dir>/name.rs` or `<dir>/name/mod.rs`;
//! - any other `name.rs` keeps its submodules in `<dir>/name/`;
//! - `mod outer { … }` adds `outer/` (after `name/` in a non-`mod.rs`
//!   file); `#[path = "d"] mod outer { … }` adds `d/` instead, relative to
//!   the enclosing module directory without `name/`;
//! - a top-level `#[path]` is relative to the file's directory; inside
//!   inline modules, to the module directory built above;
//! - `include!`, `include_str!` and `include_bytes!` are relative to the
//!   file's directory, whatever the module.
//!
//! Every file reached must lie inside the crate directory, and every code
//! reference (`mod`, `#[path]`, `include!`) must name an existing file:
//! a missing one means the guard resolved it differently from rustc. A
//! reference the guard cannot resolve is a violation too. On top of the
//! module tree, every other `.rs` file under the crate directory is scanned
//! (except the crate's own `target/` and any `node_modules/`), and a
//! symbolic link anywhere in the crate directory is reported, not followed.

use crate::buildcode::{self, OutDirInclude};
use crate::cfgscan;
use crate::clippycfg;
use crate::drawsite;
use crate::error::{Error, FileAction};
use crate::lintcheck;
use crate::metadata::{Member, array_field, string_array_field, string_field};
use crate::randscan;
use crate::report::{Report, Rule};
use crate::rngimpl;
use crate::rules;
use crate::srcscan::{self, FileRef, RefKind, RefTarget, ScopeSegment, SegmentDirectory};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// `shown` (a path relative to the crate directory) with `/` separators.
fn portable(shown: &str) -> String {
    shown.replace(std::path::MAIN_SEPARATOR, "/")
}

/// Removes `.` and `..` components without touching the file system.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// The real location of `path`: canonical when it exists (symbolic links
/// resolved), lexically normalized otherwise.
pub(crate) fn resolve(path: &Path) -> PathBuf {
    let lexical = normalize(path);
    std::fs::canonicalize(&lexical).unwrap_or(lexical)
}

/// Where a file's `mod name;` declarations look for their files.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Ownership {
    /// A crate root, a `mod.rs`, or a file reached through `#[path]` or
    /// `include!`: submodules live next to it.
    OwnsDirectory,
    /// `stem.rs` reached through `mod stem;`: submodules live in `stem/`.
    NamedFile(String),
}

/// A Rust file and how it was reached.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SourceFile {
    path: PathBuf,
    ownership: Ownership,
    /// Compiled only for tests (see the module docs).
    test_only: bool,
    /// A build script, or a file one pulls in: read for `rustc-cfg` directives that name the
    /// `clippy` atom as well (PS-845).
    build_script: bool,
}

impl SourceFile {
    fn directory(&self) -> &Path {
        self.path.parent().unwrap_or(&self.path)
    }

    /// The module directory for references inside `scope`, and the `stem/`
    /// still to add for a plain `mod name;`, or why it cannot be known.
    fn module_directory(
        &self,
        scope: &[ScopeSegment],
    ) -> Result<(PathBuf, Option<String>), String> {
        let mut directory = self.directory().to_owned();
        let mut pending_stem = match &self.ownership {
            Ownership::OwnsDirectory => None,
            Ownership::NamedFile(stem) => Some(stem.clone()),
        };
        for segment in scope {
            match &segment.directory {
                SegmentDirectory::Path(path) => {
                    directory.push(path);
                    pending_stem = None;
                }
                SegmentDirectory::Named(name) => {
                    if segment.opened_in_block && pending_stem.is_some() {
                        return Err(format!(
                            "inline `mod {name}` inside a block of a non-mod.rs file: rustc places it differently in a function body and in a macro call, so the guard cannot tell (move it out of the block)"
                        ));
                    }
                    if let Some(stem) = pending_stem.take() {
                        directory.push(stem);
                    }
                    directory.push(name);
                }
                SegmentDirectory::Unresolvable(text) => {
                    return Err(format!(
                        "inline module with `{text}`, which is not a string-literal `#[path]`"
                    ));
                }
            }
        }
        Ok((directory, pending_stem))
    }
}

/// How a file found only by the directory walk is read: by its name.
fn ownership_by_name(path: &Path) -> Ownership {
    let owns = path.file_name().is_some_and(|name| {
        ["lib.rs", "main.rs", "mod.rs", "build.rs"].contains(&name.to_string_lossy().as_ref())
    });
    match path.file_stem() {
        Some(stem) if !owns => Ownership::NamedFile(stem.to_string_lossy().into_owned()),
        _ => Ownership::OwnsDirectory,
    }
}

/// One place a reference may resolve to.
struct Candidate {
    path: PathBuf,
    ownership: Ownership,
}

/// What a scan is for.
pub(crate) enum ScanMode<'a> {
    /// A member of the root workspace: every source rule runs.
    Member,
    /// A package of a tooling workspace under `tools/` (PS-845): only the clippy-cfg rule and the
    /// reference checks run. Files may lie anywhere under `tools_root`; `exempt` are the fixture
    /// trees the walk skips, which no compiled code may touch.
    Tooling {
        /// The `tools/` directory, canonical.
        tools_root: &'a Path,
        /// The exempt fixture trees, canonical.
        exempt: &'a [PathBuf],
    },
}

impl ScanMode<'_> {
    fn exempt(&self) -> &[PathBuf] {
        match self {
            ScanMode::Member => &[],
            ScanMode::Tooling { exempt, .. } => exempt,
        }
    }

    fn is_tooling(&self) -> bool {
        matches!(self, ScanMode::Tooling { .. })
    }
}

/// Which source checks run on a member.
pub(crate) struct SourceChecks<'a> {
    /// Whether the scan is of a member or of a tooling package.
    pub(crate) mode: ScanMode<'a>,
    /// The platform-cfg scan (every member but `pigeon-platform`).
    pub(crate) platform_cfg: bool,
    /// The security-random scan of every member, `pigeon-crypto` included
    /// (PS-236): what it accepts depends on the member's `rand` series.
    pub(crate) security_random: randscan::Policy<'a>,
    /// The names under which the member reaches the `getrandom` package
    /// (PS-242: the draw-site scan).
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
    visited: BTreeSet<SourceFile>,
    scanned: BTreeSet<PathBuf>,
    queue: Vec<SourceFile>,
    /// The `include!`s of `OUT_DIR` files in non-test code (PS-376).
    out_dir_includes: BTreeSet<OutDirInclude>,
}

/// Scans every Rust file of `member`: platform cfg and build probes, and
/// `ThreadRng` randomness in non-test code (each when `checks` says so), and
/// the location of every compiled or included file.
pub(crate) fn scan_sources(
    member: &Member<'_>,
    checks: SourceChecks<'_>,
    report: &mut Report,
) -> Result<(), Error> {
    let mut walked = Vec::new();
    rust_files(member, &member.directory, &mut walked, report, &checks.mode)?;
    if walked.is_empty() {
        return Err(Error::NoRustFiles {
            crate_name: member.name.to_owned(),
            directory: member.directory.clone(),
        });
    }
    walked.sort();
    let mut scan = CrateScan {
        member,
        checks,
        report,
        visited: BTreeSet::new(),
        scanned: BTreeSet::new(),
        queue: Vec::new(),
        out_dir_includes: BTreeSet::new(),
    };
    scan.queue_targets()?;
    scan.drain()?;
    for path in walked {
        if !scan.scanned.contains(&path) {
            let ownership = ownership_by_name(&path);
            let test_only = path
                .strip_prefix(&member.directory)
                .is_ok_and(|relative| relative.starts_with("tests"));
            let build_script = path.file_name().is_some_and(|name| name == "build.rs");
            scan.queue.push(SourceFile {
                path,
                ownership,
                test_only,
                build_script,
            });
            scan.drain()?;
        }
    }
    if scan.checks.mode.is_tooling() {
        return Ok(());
    }
    scan.report.files_scanned += scan.scanned.len();
    buildcode::check(member, &scan.out_dir_includes, scan.report)
}

impl CrateScan<'_> {
    fn violation(&mut self, detail: String) {
        self.report
            .push(Rule::SourceScope, self.member.name, detail);
    }

    fn shown(&self, path: &Path) -> String {
        // Tooling files are shown relative to the repository root: they lie in several crates.
        let base = match &self.checks.mode {
            ScanMode::Member => Some(self.member.directory.as_path()),
            ScanMode::Tooling { tools_root, .. } => tools_root.parent(),
        };
        base.and_then(|base| path.strip_prefix(base).ok())
            .unwrap_or(path)
            .display()
            .to_string()
    }

    /// True when `path` lies in one of the exempt fixture trees of a tooling scan.
    fn in_exempt_tree(&self, path: &Path) -> bool {
        self.checks
            .mode
            .exempt()
            .iter()
            .any(|tree| path.starts_with(tree))
    }

    /// Queues every target root; a root outside the crate is a violation.
    fn queue_targets(&mut self) -> Result<(), Error> {
        let targets = array_field(self.member.package, "targets")?;
        if targets.is_empty() {
            return Err(Error::NoTargets {
                crate_name: self.member.name.to_owned(),
            });
        }
        for target in targets {
            let source = string_field(target, "src_path")?;
            let name = string_field(target, "name")?;
            let kinds = string_array_field(target, "kind")?.join(", ");
            let path = resolve(Path::new(source));
            if self.in_exempt_tree(&path) {
                let shown = self.shown(&path);
                clippycfg::check_exempt_reference(
                    self.member.name,
                    &shown,
                    1,
                    "target",
                    self.report,
                );
            } else if path.starts_with(&self.member.directory) {
                let target_kinds = string_array_field(target, "kind")?;
                self.queue.push(SourceFile {
                    path,
                    ownership: Ownership::OwnsDirectory,
                    test_only: target_kinds.contains(&"test"),
                    build_script: target_kinds.contains(&"custom-build"),
                });
            } else {
                self.violation(format!(
                    "target `{name}` ({kinds}) has its source {source} outside the crate directory"
                ));
            }
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<(), Error> {
        while let Some(file) = self.queue.pop() {
            if self.visited.insert(file.clone()) {
                self.scan_file(&file)?;
            }
        }
        Ok(())
    }

    fn scan_file(&mut self, file: &SourceFile) -> Result<(), Error> {
        let src = std::fs::read_to_string(&file.path)
            .map_err(|source| Error::io(FileAction::Read, &file.path, source))?;
        let shown = self.shown(&file.path);
        let tooling = self.checks.mode.is_tooling();
        if self.scanned.insert(file.path.clone()) {
            if !tooling {
                lintcheck::check_source(self.member.name, &portable(&shown), &src, self.report);
            }
            clippycfg::check_source(
                self.checks.reviewed_strings,
                self.member.name,
                &portable(&shown),
                &src,
                (file.build_script, tooling),
                self.report,
            );
            self.report.clippy_cfg_files_checked += 1;
            if self.checks.platform_cfg && !tooling {
                self.platform_cfgs(&shown, &src);
            }
        }
        if !file.test_only && !tooling {
            for finding in randscan::findings(&src, &self.checks.security_random) {
                self.report.push(
                    Rule::SecurityRandom,
                    self.member.name,
                    format!("{shown}:{}: {}", finding.line, finding.detail),
                );
            }
        }
        if !file.test_only && !tooling {
            self.draw_sites(&shown, &src);
            self.rng_impls(&shown, &src);
        }
        let found = srcscan::scan(&src);
        for name_use in found.builtin_name_uses {
            self.violation(format!(
                "{shown}:{}: `{}` named without `!` (a renamed or re-exported built-in reads files the guard cannot follow; call `{}!` directly)",
                name_use.line, name_use.name, name_use.name
            ));
        }
        for file_ref in &found.refs {
            self.reference(file, &shown, file_ref);
        }
        Ok(())
    }

    /// The draw-site scan of one non-test file (PS-242).
    fn draw_sites(&mut self, shown: &str, src: &str) {
        let allowed = rules::draw_site_names(self.member.name, &portable(shown));
        for finding in drawsite::findings(src, allowed, self.checks.getrandom_names) {
            self.report.push(
                Rule::DrawSite,
                self.member.name,
                format!("{shown}:{}: {}", finding.line, finding.detail),
            );
        }
    }

    /// The generator-trait scan of one non-test file (PS-243).
    fn rng_impls(&mut self, shown: &str, src: &str) {
        let allowed = rngimpl::allowed_rng_impls(self.member.name, &portable(shown));
        for finding in rngimpl::findings(src, allowed) {
            self.report.push(
                Rule::RngImpl,
                self.member.name,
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

    /// Checks one reference of `file` and queues the code file it reaches.
    fn reference(&mut self, file: &SourceFile, shown: &str, file_ref: &FileRef) {
        self.record_out_dir_include(file, shown, file_ref);
        if file.build_script && file_ref.kind.is_code() {
            clippycfg::check_build_script_reference(
                self.member.name,
                shown,
                file_ref.line,
                file_ref.kind.name(),
                self.report,
            );
        }
        let at = format!("{shown}:{}: {}", file_ref.line, file_ref.kind.name());
        let (written, candidates) = match self.candidates(file, file_ref) {
            Ok(Some(found)) => found,
            Ok(None) => return,
            Err(reason) => return self.violation(format!("{at}: {reason}")),
        };
        let allowed_root = match &self.checks.mode {
            ScanMode::Member => &self.member.directory,
            ScanMode::Tooling { tools_root, .. } => *tools_root,
        };
        if candidates
            .iter()
            .any(|candidate| !candidate.path.starts_with(allowed_root))
        {
            return self.violation(format!(
                "{at} pulls in \"{written}\", outside the crate directory"
            ));
        }
        if !file_ref.kind.is_code() {
            return;
        }
        if candidates
            .iter()
            .any(|candidate| self.in_exempt_tree(&candidate.path))
        {
            return clippycfg::check_exempt_reference(
                self.member.name,
                shown,
                file_ref.line,
                file_ref.kind.name(),
                self.report,
            );
        }
        match candidates.into_iter().find(|candidate| candidate.path.is_file()) {
            Some(Candidate { path, ownership }) => self.queue.push(SourceFile {
                path,
                ownership,
                test_only: file.test_only || file_ref.test_only,
                build_script: file.build_script,
            }),
            None => self.violation(format!(
                "{at} \"{written}\" names no existing file: the guard cannot see what rustc would compile"
            )),
        }
    }

    /// Notes an `include!` of a file under `OUT_DIR` in non-test code: Rust
    /// the build script wrote, for [`Rule::GeneratedCode`] (PS-376).
    /// `include_str!` and `include_bytes!` are data and not noted.
    fn record_out_dir_include(&mut self, file: &SourceFile, shown: &str, file_ref: &FileRef) {
        let RefTarget::OutDir(generated) = &file_ref.target else {
            return;
        };
        if file_ref.kind == RefKind::Include && !file.test_only && !file_ref.test_only {
            self.out_dir_includes.insert(OutDirInclude {
                file: portable(shown),
                line: file_ref.line,
                generated: generated.clone(),
            });
        }
    }

    /// What a reference is written as and where it may resolve (resolved),
    /// `None` for a file generated in `OUT_DIR`, or why it cannot be known.
    fn candidates(
        &self,
        file: &SourceFile,
        file_ref: &FileRef,
    ) -> Result<Option<(String, Vec<Candidate>)>, String> {
        let owned = |path: PathBuf| Candidate {
            path: resolve(&path),
            ownership: Ownership::OwnsDirectory,
        };
        Ok(Some(match (&file_ref.target, file_ref.kind) {
            // Generated by this crate's own build script, which is scanned.
            (RefTarget::OutDir(_), _) => return Ok(None),
            (RefTarget::Unresolvable(reason), _) => return Err(reason.clone()),
            (RefTarget::ManifestDir(path), _) => (
                format!("$CARGO_MANIFEST_DIR{path}"),
                vec![owned(
                    self.member.directory.join(path.trim_start_matches('/')),
                )],
            ),
            (RefTarget::Literal(path), RefKind::PathModule) => {
                let (directory, _) = file.module_directory(&file_ref.scope.segments)?;
                (path.clone(), vec![owned(directory.join(path))])
            }
            (RefTarget::Literal(path), _) => {
                (path.clone(), vec![owned(file.directory().join(path))])
            }
            (RefTarget::ModuleName(name), _) => {
                let (mut directory, pending_stem) =
                    file.module_directory(&file_ref.scope.segments)?;
                if let Some(stem) = pending_stem {
                    directory.push(stem);
                }
                let named = Candidate {
                    path: resolve(&directory.join(format!("{name}.rs"))),
                    ownership: Ownership::NamedFile(name.clone()),
                };
                let module_rs = owned(directory.join(name).join("mod.rs"));
                let written = format!(
                    "{} or {}",
                    self.shown(&named.path),
                    self.shown(&module_rs.path)
                );
                (written, vec![named, module_rs])
            }
        }))
    }
}

/// Every `.rs` file under `directory`, skipping the crate's own `target/`
/// and any `node_modules/`. A symbolic link is reported, not followed.
fn rust_files(
    member: &Member<'_>,
    directory: &Path,
    out: &mut Vec<PathBuf>,
    report: &mut Report,
    mode: &ScanMode<'_>,
) -> Result<(), Error> {
    let entries = std::fs::read_dir(directory)
        .map_err(|source| Error::io(FileAction::List, directory, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::io(FileAction::List, directory, source))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let file_type = entry
            .file_type()
            .map_err(|source| Error::io(FileAction::Inspect, &path, source))?;
        if file_type.is_symlink() {
            report.push(
                Rule::SourceScope,
                member.name,
                format!(
                    "{}: symbolic link inside the crate directory (the guard does not follow links)",
                    path.strip_prefix(&member.directory)
                        .unwrap_or(&path)
                        .display()
                ),
            );
        } else if file_type.is_dir() {
            // `target` is pruned at the crate root only, and `node_modules` only for members:
            // tooling trees are exempt by exact path ([`ScanMode::Tooling`]), never by name. A
            // directory with a manifest of its own is another package of the tooling tree: cargo
            // does not make it part of this one, and the walk of `tools/` scans it on its own.
            let skip = (file_name == "node_modules" && !mode.is_tooling())
                || (file_name == "target" && directory == member.directory)
                || mode.exempt().contains(&path)
                || (mode.is_tooling() && path.join("Cargo.toml").is_file());
            if !skip {
                rust_files(member, &path, out, report, mode)?;
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
    Ok(())
}
