// SPDX-License-Identifier: AGPL-3.0-only
//! The macro rules over the expansions the compiler recorded in a unit.
//!
//! *Members.* Every macro that expands in a unit of a workspace member and is neither written in the
//! unit's own crate nor in `core`, `alloc` or `std` of the sysroot must be defined in a crates.io release
//! of the cargo home whose package has a reviewed row in the root `deny.toml` (`[bans] allow`, reason
//! `reviewed: ...`; see [`pigeon_keylint_support::reviewed`]). A package that is only listed there, a
//! path, git, patched, vendored or generated definition, and a macro with no definition are refused.
//! The rule reads the compiler's own expansion records, so the way a macro is named (a rebound `std`, a
//! glob, a re-export, a path call, a `$crate` path) does not matter: rustc has resolved it already.
//!
//! *The key adapter.* Every expansion whose call site lies in `crates/crypto/src/keys` must also not be
//! a macro written in this crate (the adapter defines none, see [`crate::source_files`]), must not be one
//! of the file loaders of the standard library, and may come from a registry package only when it is one
//! of [`KEYS_MACRO_PACKAGES`]. The expansions with a call site there are returned as sites, to be matched
//! against the invocations the parser finds in the same files ([`crate::source_files`]).

use crate::config::Settings;
use crate::keys::Reporter;
use crate::scope::Scope;
use pigeon_keylint_support::expansions::local_expansion_count;
use pigeon_keylint_support::reviewed::{registry_package, reviewed_packages};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;
use rustc_span::FileName;
use rustc_span::hygiene::{ExpnKind, LocalExpnId, MacroKind, debug_hygiene_data};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The registry packages whose macros may expand inside `src/keys` besides the standard library: the
/// property tests of the adapter (`proptest`) and the store traits of libsignal (`async-trait`). A new entry
/// is a reviewed change: its macros then run inside the key adapter, and the review checks that they never
/// take a token tree that carries `cfg` or `cfg_attr` apart from its group and build an attribute from the
/// pieces (the cfg rule of the adapter reads the tokens of the call, not the expansion).
const KEYS_MACRO_PACKAGES: [&str; 2] = ["proptest", "async-trait"];

/// The sysroot this driver was built against: the standard library is trusted only below it.
const SYSROOT: &str = env!("KEYLINT_SYSROOT");

/// The crates of the standard library whose macros are trusted when they come from the sysroot.
const STANDARD_CRATES: [&str; 3] = ["core", "alloc", "std"];

/// The macros of the standard library that load a file at compile time; the code of such a file is not
/// covered by the digest of `src/keys` (the digest pins only `src/keys`).
const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// True when the macro is defined in `core`, `alloc` or `std` of the sysroot this driver was built
/// against, by origin and never by name (the only macros a pinned node may contain).
pub fn is_sysroot_macro(tcx: TyCtxt<'_>, definition: DefId) -> bool {
    !definition.is_local()
        && STANDARD_CRATES.contains(&tcx.crate_name(definition.krate).as_str())
        && comes_from_sysroot(tcx, definition)
}

/// True when every file the crate was loaded from lies in the sysroot this driver was built against.
fn comes_from_sysroot(tcx: TyCtxt<'_>, definition: DefId) -> bool {
    let source = tcx.used_crate_source(definition.krate);
    let sysroot = Path::new(SYSROOT);
    let paths: Vec<&Path> = [&source.dylib, &source.rlib, &source.rmeta]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    !paths.is_empty() && paths.iter().all(|path| path.starts_with(sysroot))
}

/// What the origin judgement reads once per unit: the reviewed rows and the cargo home.
struct Judge {
    cargo_home: PathBuf,
    reviewed: BTreeSet<(String, String)>,
}

impl Judge {
    fn load(root: &Path) -> Result<Self, String> {
        let file = root.join("deny.toml");
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
        let reviewed = reviewed_packages(&text)?;
        let cargo_home = match std::env::var_os("CARGO_HOME") {
            Some(home) => PathBuf::from(home),
            None => {
                PathBuf::from(std::env::var_os("HOME").ok_or("neither CARGO_HOME nor HOME is set")?)
                    .join(".cargo")
            }
        };
        Ok(Self {
            cargo_home,
            reviewed,
        })
    }

    /// The registry package that defines the macro, or why it is not one: its place, never its name.
    fn package(&self, tcx: TyCtxt<'_>, definition: DefId) -> Result<(String, String), String> {
        let file = match tcx
            .sess
            .source_map()
            .span_to_filename(tcx.def_span(definition))
        {
            FileName::Real(real) => real.local_path().map(Path::to_path_buf),
            _ => None,
        };
        file.and_then(|file| registry_package(&file, &self.cargo_home))
            .ok_or_else(|| {
                "it is not defined in a crates.io release of the cargo home (a path, git, patched, vendored or generated definition is refused)".to_owned()
            })
    }

    /// The reviewed registry package that defines the macro, or why there is none.
    fn reviewed_package(
        &self,
        tcx: TyCtxt<'_>,
        definition: DefId,
    ) -> Result<(String, String), String> {
        let (name, version) = self.package(tcx, definition)?;
        if self.reviewed.contains(&(name.clone(), version.clone())) {
            Ok((name, version))
        } else {
            Err(format!(
                "`{name} {version}` has no reviewed row in deny.toml (no row, or a row marked listed-only)"
            ))
        }
    }
}

/// Loads the judge once, on the first macro that needs it; a failure is fatal for the unit.
fn judge_of<'a>(
    slot: &'a mut Option<Judge>,
    settings: &Settings,
    reporter: &mut Reporter<'_>,
) -> Option<&'a Judge> {
    if slot.is_none() {
        match Judge::load(&settings.root) {
            Ok(judge) => *slot = Some(judge),
            Err(message) => {
                reporter.fatal(format!(
                    "keylint: cannot read the reviewed macro rows: {message}"
                ));
                return None;
            }
        }
    }
    slot.as_ref()
}

/// Judges every macro that expands in the unit against the reviewed rows of `deny.toml`.
pub fn check_members(tcx: TyCtxt<'_>, settings: &Settings, reporter: &mut Reporter<'_>) {
    let count = match local_expansion_count(&debug_hygiene_data(false)) {
        Ok(count) => count,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot enumerate the macro expansions: {message}"
            ));
            return;
        }
    };
    let mut judge = None;
    for index in 0..count {
        let data = LocalExpnId::from_u32(index).expn_data();
        if !matches!(data.kind, ExpnKind::Macro(..)) {
            continue;
        }
        let Some(definition) = data.macro_def_id else {
            // A derive helper attribute (`#[error(..)]`) or a built-in attribute is recorded as an
            // attribute expansion without a definition: it is inert, the derive that reads it is its
            // own record. Any other kind without a definition cannot be judged.
            if !matches!(data.kind, ExpnKind::Macro(MacroKind::Attr, _)) {
                reporter.error(
                    data.call_site,
                    "keylint: a macro expansion has no macro definition, so its origin cannot be judged".to_owned(),
                );
            }
            continue;
        };
        if definition.is_local() || is_sysroot_macro(tcx, definition) {
            continue;
        }
        let Some(judge) = judge_of(&mut judge, settings, reporter) else {
            return;
        };
        if let Err(why) = judge.reviewed_package(tcx, definition) {
            reporter.error(
                data.call_site,
                format!(
                    "keylint: macro origin: the macro `{}` of the crate `{}` is refused: {why}",
                    tcx.item_name(definition),
                    tcx.crate_name(definition.krate)
                ),
            );
        }
    }
}

/// Checks every expansion with a call site in the adapter and returns the call sites it saw.
pub fn check(
    tcx: TyCtxt<'_>,
    settings: &Settings,
    scope: &Scope,
    reporter: &mut Reporter<'_>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut judge = None;
    let count = match local_expansion_count(&debug_hygiene_data(false)) {
        Ok(count) => count,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot enumerate the macro expansions: {message}"
            ));
            return seen;
        }
    };
    for index in 0..count {
        let data = LocalExpnId::from_u32(index).expn_data();
        if !matches!(data.kind, ExpnKind::Macro(..)) {
            continue;
        }
        let source = data.call_site.source_callsite();
        if !scope.span_file_inside(tcx, source) {
            continue;
        }
        if scope.span_file_inside(tcx, data.call_site)
            && let Some(site) = scope.site(tcx, data.call_site)
        {
            seen.insert(site);
        }
        let Some(definition) = data.macro_def_id else {
            reporter.error(
                data.call_site,
                "keylint: a macro expansion in src/keys has no macro definition, so it cannot be judged".to_owned(),
            );
            continue;
        };
        if definition.is_local() {
            let place = if scope.span_file_inside(tcx, tcx.def_span(definition)) {
                "in src/keys, which may define no macro"
            } else {
                "in this crate outside src/keys"
            };
            reporter.error(
                data.call_site,
                format!(
                    "keylint: a macro expanded in src/keys is defined {place}: `{}`",
                    tcx.item_name(definition)
                ),
            );
        } else if is_sysroot_macro(tcx, definition)
            && INCLUDE_MACROS.contains(&tcx.item_name(definition).as_str())
        {
            reporter.error(
                data.call_site,
                format!(
                    "keylint: `{}!` in src/keys loads code the reviewed digest does not cover",
                    tcx.item_name(definition)
                ),
            );
        } else if !is_sysroot_macro(tcx, definition)
            && let Some(judge) = judge_of(&mut judge, settings, reporter)
        {
            match judge.reviewed_package(tcx, definition) {
                Ok((name, _)) if KEYS_MACRO_PACKAGES.contains(&name.as_str()) => {}
                Ok((name, version)) => reporter.error(
                    data.call_site,
                    format!(
                        "keylint: a macro of `{name} {version}` expands in src/keys, which only the standard library and {KEYS_MACRO_PACKAGES:?} may"
                    ),
                ),
                Err(why) => reporter.error(
                    data.call_site,
                    format!("keylint: a macro expanded in src/keys must come from a reviewed registry crate: {why}"),
                ),
            }
        }
    }
    seen
}
