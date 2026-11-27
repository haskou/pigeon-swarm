// SPDX-License-Identifier: AGPL-3.0-only
//! The key-type rule: resolve the key types in the unit, then scan every body and every item
//! outside the adapter and report each place a key type is reachable.

use crate::config::{MacroOrigin, Settings};
use crate::expansions;
use crate::finder::Finder;
use crate::item_files;
use crate::macro_origin;
use crate::origin::Trust;
use crate::random;
use crate::rule::Rule;
use crate::scan_bodies;
use crate::scan_items;
use crate::scope::Scope;
use crate::source_files;
use crate::suppressions;
use crate::unit::Unit;
use pigeon_keylint_support::location;
use pigeon_keylint_support::macro_origin::MacroSection;
use pigeon_keylint_support::random_report::RandomSection;
use pigeon_keylint_support::report::AdapterSites;
use pigeon_keylint_support::rows::KeyPath;
use pigeon_keylint_support::suppressions::SuppressionSection;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{CrateNum, DefId, LocalDefId};
use rustc_middle::ty::{Ty, TyCtxt};
use rustc_span::{FileName, Span};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

/// Emits the errors of one unit, once per source line, and counts them.
pub struct Reporter<'tcx> {
    tcx: TyCtxt<'tcx>,
    base: PathBuf,
    seen: BTreeSet<(String, usize)>,
    /// How many errors were emitted.
    pub count: u32,
}

impl<'tcx> Reporter<'tcx> {
    /// A reporter of one rule for the unit analysed from `base`; each rule owns one, so a finding of one
    /// rule never hides a finding of another on the same line.
    pub fn new(tcx: TyCtxt<'tcx>, base: PathBuf) -> Self {
        Self {
            tcx,
            base,
            seen: BTreeSet::new(),
            count: 0,
        }
    }

    /// Emits `message` at the call site of `span` unless that source line already has an error.
    pub fn error(&mut self, span: Span, message: String) {
        let span = span.source_callsite();
        let position = self.tcx.sess.source_map().lookup_char_pos(span.lo());
        // The same file reached by a loaded module (relative to the working directory) and by the parser
        // pass (absolute) is one file: key by the normalized path.
        let file = match &position.file.name {
            FileName::Real(real) => real.local_path().map_or_else(
                || {
                    position
                        .file
                        .name
                        .prefer_local_unconditionally()
                        .to_string()
                },
                |path| location::normalize(path, &self.base).display().to_string(),
            ),
            other => other.prefer_local_unconditionally().to_string(),
        };
        let key = (file, position.line);
        if self.seen.insert(key) {
            self.count += 1;
            self.tcx.dcx().span_err(span, message);
        }
    }

    /// Emits an error that has no source line (a failed precondition of the rule).
    pub fn fatal(&mut self, message: String) {
        self.count += 1;
        self.tcx.dcx().err(message);
    }
}

/// The crate with this name among the unit's dependencies, if the unit depends on it at all.
fn dependency(tcx: TyCtxt<'_>, name: &str) -> Option<CrateNum> {
    crates_named(tcx, name).first().copied()
}

/// Every loaded crate with this name: a lock may hold several versions of one package, and a rule
/// about a type that several of them define must look at each.
pub fn crates_named(tcx: TyCtxt<'_>, name: &str) -> Vec<CrateNum> {
    tcx.crates(())
        .iter()
        .copied()
        .filter(|krate| tcx.crate_name(*krate).as_str() == name)
        .collect()
}

/// Resolves a path like `libsignal_core::curve::PublicKey` through the module children of the crate,
/// following re-exports. `Ok(None)` when the unit does not depend on the crate; an error when it does
/// and the path is gone or names something that cannot be a key type (a libsignal change that moved a
/// key type, or turned it into an alias or a function, must not turn the lint off).
///
/// Every segment but the last must be a module and the last must be a struct, enum or union: those kinds
/// live in the type namespace, so a tuple-struct constructor, a function or an alias of the same name
/// never wins over the type.
fn resolve(tcx: TyCtxt<'_>, path: &KeyPath) -> Result<Option<DefId>, String> {
    let Some(krate) = dependency(tcx, &path.0[0]) else {
        return Ok(None);
    };
    resolve_in(tcx, krate, path).map(Some)
}

/// Resolves `path` below the root of `krate` (its first segment names the crate and is skipped).
///
/// # Errors
/// A segment is gone, or is not the kind of item the path needs there.
pub fn resolve_in(tcx: TyCtxt<'_>, krate: CrateNum, path: &KeyPath) -> Result<DefId, String> {
    let mut current = krate.as_def_id();
    let last = path.0.len() - 1;
    for (position, segment) in path.0.iter().enumerate().skip(1) {
        let named: Vec<DefKind> = tcx
            .module_children(current)
            .iter()
            .filter(|child| child.ident.as_str() == segment.as_str())
            .filter_map(|child| match child.res {
                Res::Def(kind, _) => Some(kind),
                _ => None,
            })
            .collect();
        if named.is_empty() {
            return Err(format!(
                "the key path `{}` no longer resolves at `{segment}`",
                path.display()
            ));
        }
        let wanted = if position == last {
            "a struct, enum or union"
        } else {
            "a module"
        };
        let child = tcx
            .module_children(current)
            .iter()
            .find(|child| {
                child.ident.as_str() == segment.as_str()
                    && matches!(child.res, Res::Def(kind, _) if is_wanted(kind, position == last))
            })
            .ok_or_else(|| {
                format!(
                    "the key path `{}` names `{segment}`, which is not {wanted} (found {named:?})",
                    path.display()
                )
            })?;
        current = child.res.def_id();
    }
    Ok(current)
}

/// The last segment of a key path must be a type that can be held; the others must be modules.
fn is_wanted(kind: DefKind, last: bool) -> bool {
    if last {
        matches!(kind, DefKind::Struct | DefKind::Enum | DefKind::Union)
    } else {
        kind == DefKind::Mod
    }
}

/// The macro rules for the adapter crate: the file rule for its items, the parser pass over `src/keys`
/// and the definition-site rule for every expansion there. Returns the two site lists for the report.
fn adapter_rules<'tcx>(
    tcx: TyCtxt<'tcx>,
    settings: &Settings,
    scope: &Scope,
    reporter: &mut Reporter<'tcx>,
) -> AdapterSites {
    let trust = match Trust::load(&settings.root) {
        Ok(trust) => trust,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot read the macro trust inputs: {message}"
            ));
            return AdapterSites::default();
        }
    };
    item_files::check(tcx, scope, reporter);
    let parsed = source_files::scan(tcx, scope, reporter);
    let seen = expansions::check(tcx, scope, &trust, reporter);
    AdapterSites {
        parsed: parsed.sites.into_iter().collect(),
        seen: seen.into_iter().collect(),
    }
}

/// What one analysed unit reports: the errors it emitted, for the adapter crate the macro sites it saw,
/// and the facts of the suppression-site rule.
pub struct Outcome {
    /// How many errors the rules emitted.
    pub violations: u32,
    /// The macro sites, only for the adapter crate.
    pub adapter: Option<AdapterSites>,
    /// The suppression sites and the parser counts of the unit.
    pub suppressions: SuppressionSection,
    /// The crates whose macros expanded in the unit (PS-855).
    pub macros: MacroSection,
    /// The draw functions and generator implementations of the unit.
    pub random: RandomSection,
}

/// The key rule as a [`Rule`]: the key types, judged everywhere but in the key adapter.
struct KeyRule<'a> {
    finder: Finder,
    scope: &'a Scope,
}

impl Rule for KeyRule<'_> {
    fn body_finder(&self, tcx: TyCtxt<'_>, root: LocalDefId) -> Option<&Finder> {
        (!self.scope.is_inside(tcx, root)).then_some(&self.finder)
    }

    fn item_finder(&self, tcx: TyCtxt<'_>, item: LocalDefId) -> Option<&Finder> {
        self.body_finder(tcx, item)
    }

    fn found(&self, found: Ty<'_>, place: &str) -> String {
        format!(
            "libsignal key type `{found}` outside crates/crypto/src/keys ({place}); hold the adapter newtype instead (PS-785, PS-796)"
        )
    }

    fn cannot_normalize(&self, ty: Ty<'_>, place: &str) -> String {
        format!(
            "keylint: cannot normalize `{ty}` ({place}), so it cannot be shown to be free of key types"
        )
    }
}

/// Applies the rules to one analysed unit. The product-row mode runs every rule but the suppression-site
/// rule: the key rule judges each product build as built, and the pinned digests of the suppression rule
/// describe the feature sets of the workspace runs (PS-855, PS-964).
pub fn run(tcx: TyCtxt<'_>, settings: &Settings, unit: &Unit) -> Outcome {
    let mut reporter = Reporter::new(tcx, unit.base.clone());
    let suppressions = if settings.macro_origin == MacroOrigin::JudgeProduct {
        SuppressionSection::empty(crate::BUILT_WITH, &settings.rows_text)
    } else {
        suppressions::run(tcx, settings, unit, &mut reporter)
    };
    let macros = macro_origin::run(tcx, settings, &mut reporter);
    let (key_violations, adapter) = key_rules(tcx, settings, unit, reporter);
    let (random_violations, random) = random::run(tcx, unit);
    Outcome {
        violations: key_violations + random_violations,
        adapter,
        suppressions,
        macros,
        random,
    }
}

/// The key-type rule and the adapter rules; `reporter` already holds the errors of earlier rules.
fn key_rules<'tcx>(
    tcx: TyCtxt<'tcx>,
    settings: &Settings,
    unit: &Unit,
    mut reporter: Reporter<'tcx>,
) -> (u32, Option<AdapterSites>) {
    let mut keys = HashSet::new();
    for path in &settings.key_paths {
        match resolve(tcx, path) {
            Ok(Some(definition)) => {
                keys.insert(definition);
            }
            Ok(None) => {}
            Err(message) => reporter.fatal(format!("keylint: {message}")),
        }
    }
    let scope = match Scope::new(tcx, unit, &settings.root) {
        Ok(scope) => scope,
        Err(message) => {
            reporter.fatal(format!("keylint: {message}"));
            return (reporter.count, None);
        }
    };
    let sites = scope
        .is_adapter_crate()
        .then(|| adapter_rules(tcx, settings, &scope, &mut reporter));
    let rule = KeyRule {
        finder: Finder::new(keys),
        scope: &scope,
    };
    let finder = &rule.finder;
    if scope.is_adapter_crate() && finder.is_empty() {
        reporter.fatal("keylint: no key type of the key list resolves in the adapter crate, so the lint would forbid nothing".to_owned());
        return (reporter.count, sites);
    }
    if !finder.is_empty() {
        scan_bodies::scan(tcx, &rule, &mut reporter);
        scan_items::scan(tcx, &rule, &mut reporter);
    }
    (reporter.count, sites)
}
