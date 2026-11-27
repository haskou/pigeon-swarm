// SPDX-License-Identifier: AGPL-3.0-only
//! The randomness rules (ADR 0013 section 3.8), over the type-check results of every judged unit:
//!
//! - **Rule V**: a value of a generator type ([`GENERATOR_TYPES`]) in any body or item type is an error,
//!   except in the body of a draw function of [`DRAW_SITES`] that lists that generator. clippy sees only
//!   spellings of the type name; a glob, an alias and an inferred `Default` name no type and are found
//!   here by the type the compiler recorded, in every loaded crate of the generator's crate name.
//! - **Clause (c)**: every local `impl` of a trait of a crate named `rand_core` matches one row of
//!   [`RNG_IMPL_SITES`] by package, file, trait and self type, once.
//!
//! Findings are driver errors with their own [`Reporter`]; no `#[allow]` or `#[expect]` hides them. The
//! unit report carries the rows the unit matched, and the helper fails a row no unit saw.

use crate::finder::Finder;
use crate::keys::{Reporter, crates_named, resolve_in};
use crate::rule::Rule;
use crate::scan_bodies;
use crate::scan_items;
use crate::unit::Unit;
use pigeon_keylint_support::location;
use pigeon_keylint_support::random_report::{
    RandomSection, draw_key, empty_trait_set_problem, impl_key,
};
use pigeon_keylint_support::random_sites::{DRAW_SITES, GENERATOR_TYPES, allowed_rng_impls};
use pigeon_keylint_support::rows::KeyPath;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Span;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The crate whose traits clause (c) guards.
const GENERATOR_TRAIT_CRATE: &str = "rand_core";

/// Applies both rules to one analysed unit; returns the number of errors and the unit's section.
pub fn run(tcx: TyCtxt<'_>, unit: &Unit) -> (u32, RandomSection) {
    let mut reporter = Reporter::new(tcx, unit.base.clone());
    let mut section = RandomSection::default();
    let generators = resolve_generators(tcx);
    let rows = draw_rows(tcx, unit, &generators, &mut reporter, &mut section);
    if !generators.is_empty() {
        let rule = GeneratorRule {
            full: Finder::new(generators.values().flatten().copied().collect()),
            in_draw: rows
                .into_iter()
                .map(|(root, allowed)| (root, finder_without(&generators, &allowed)))
                .collect(),
        };
        scan_bodies::scan(tcx, &rule, &mut reporter);
        scan_items::scan(tcx, &rule, &mut reporter);
    }
    implementations(tcx, unit, &mut reporter, &mut section);
    section.draws.sort();
    section.impls.sort();
    (reporter.count, section)
}

/// The definitions of every generator type the unit's crates define, by the path of
/// [`GENERATOR_TYPES`] that found them. A path is resolved in every loaded crate of its first segment;
/// a crate that lacks it (another version, another feature set) is no error: a type that no loaded
/// crate defines cannot appear in the unit.
type Generators = HashMap<&'static str, Vec<DefId>>;

fn resolve_generators(tcx: TyCtxt<'_>) -> Generators {
    let mut all = Generators::new();
    for path in GENERATOR_TYPES {
        let key = KeyPath(path.split("::").map(str::to_owned).collect());
        let found: Vec<DefId> = crates_named(tcx, &key.0[0])
            .into_iter()
            .filter_map(|krate| resolve_in(tcx, krate, &key).ok())
            .collect();
        if !found.is_empty() {
            all.insert(*path, found);
        }
    }
    all
}

/// The finder for the body of a draw function: every generator but the ones its row lists.
fn finder_without(generators: &Generators, allowed: &HashSet<DefId>) -> Finder {
    let others = generators.values().flatten();
    Finder::new(
        others
            .filter(|definition| !allowed.contains(definition))
            .copied()
            .collect(),
    )
}

/// Rule V as a [`Rule`]: every body and item judged, but a draw function's body for its own generators.
struct GeneratorRule {
    full: Finder,
    in_draw: HashMap<LocalDefId, Finder>,
}

impl Rule for GeneratorRule {
    fn body_finder(&self, _tcx: TyCtxt<'_>, root: LocalDefId) -> Option<&Finder> {
        Some(self.in_draw.get(&root).unwrap_or(&self.full))
    }

    fn item_finder(&self, _tcx: TyCtxt<'_>, _item: LocalDefId) -> Option<&Finder> {
        Some(&self.full)
    }

    fn found(&self, found: Ty<'_>, place: &str) -> String {
        format!(
            "randomness: generator type `{found}` outside the draw functions of DRAW_SITES ({place}); draw through the aborting path of pigeon-crypto (ADR 0013 sections 3.1 and 3.6)"
        )
    }

    fn cannot_normalize(&self, ty: Ty<'_>, place: &str) -> String {
        format!(
            "randomness: cannot normalize `{ty}` ({place}), so it cannot be shown to hold no generator"
        )
    }
}

/// The definition path of `definition` without the crate, impl disambiguators included: the owner path
/// the suppression-site printer writes (`random::{impl#0}::try_fill`).
fn owner_path(tcx: TyCtxt<'_>, definition: DefId) -> String {
    tcx.def_path(definition)
        .data
        .iter()
        .map(|segment| segment.as_sym(true).as_str().to_owned())
        .collect::<Vec<_>>()
        .join("::")
}

/// The file of `span` relative to the package folder, `/` separated; `None` for a virtual file.
fn package_file(tcx: TyCtxt<'_>, unit: &Unit, span: Span) -> Option<String> {
    let name = tcx
        .sess
        .source_map()
        .span_to_filename(span.source_callsite());
    let path = name.into_local_path()?;
    let absolute = location::normalize(&path, &unit.base);
    let manifest = location::normalize(&unit.manifest_directory, &unit.base);
    let relative = absolute.strip_prefix(manifest).ok()?;
    Some(relative.to_string_lossy().replace('\\', "/"))
}

/// Finds the draw functions of this unit's package: a function matches a row by owner path and by the
/// file of its span, and is returned with the generators its row allows. A row generator that resolves
/// in no loaded crate is fatal: the path moved while the draw still compiles.
fn draw_rows<'tcx>(
    tcx: TyCtxt<'tcx>,
    unit: &Unit,
    generators: &Generators,
    reporter: &mut Reporter<'tcx>,
    section: &mut RandomSection,
) -> HashMap<LocalDefId, HashSet<DefId>> {
    let mut rows = HashMap::new();
    for site in DRAW_SITES
        .iter()
        .filter(|site| site.crate_name == unit.package)
    {
        for owner in tcx.hir_body_owners() {
            if !matches!(tcx.def_kind(owner), DefKind::Fn | DefKind::AssocFn) {
                continue;
            }
            let path = owner_path(tcx, owner.to_def_id());
            let Some(function) = site.functions.iter().find(|row| row.owner == path) else {
                continue;
            };
            let file = package_file(tcx, unit, tcx.def_span(owner));
            if file.as_deref() != Some(site.file) {
                continue;
            }
            let mut allowed = HashSet::new();
            for generator in function.generators {
                match generators.get(generator) {
                    Some(found) => allowed.extend(found.iter().copied()),
                    None => reporter.fatal(format!("randomness: the draw function `{path}` lists `{generator}`, which resolves in no loaded crate")),
                }
            }
            section
                .draws
                .push(draw_key(&unit.package, site.file, function.owner));
            rows.insert(owner, allowed);
        }
    }
    rows
}

/// Every trait that a crate named `rand_core` defines, found by walking its modules. Only items defined
/// in that crate count: a module or trait the crate merely re-exports (`core::ops::DerefMut`, a trait of
/// another crate) is not a generator trait.
fn generator_traits(tcx: TyCtxt<'_>) -> HashSet<DefId> {
    let mut traits = HashSet::new();
    for krate in crates_named(tcx, GENERATOR_TRAIT_CRATE) {
        let mut seen = HashSet::new();
        let mut pending = vec![krate.as_def_id()];
        while let Some(module) = pending.pop() {
            if !seen.insert(module) {
                continue;
            }
            for child in tcx.module_children(module) {
                match child.res {
                    Res::Def(DefKind::Trait, definition) if definition.krate == krate => {
                        traits.insert(definition);
                    }
                    Res::Def(DefKind::Mod, definition) if definition.krate == krate => {
                        pending.push(definition);
                    }
                    _ => {}
                }
            }
        }
    }
    traits
}

/// Clause (c): every local implementation of a generator trait is a row of [`RNG_IMPL_SITES`], once.
fn implementations<'tcx>(
    tcx: TyCtxt<'tcx>,
    unit: &Unit,
    reporter: &mut Reporter<'tcx>,
    section: &mut RandomSection,
) {
    let traits = generator_traits(tcx);
    let loaded = crates_named(tcx, GENERATOR_TRAIT_CRATE).len();
    if let Some(problem) = empty_trait_set_problem(loaded, traits.len()) {
        reporter.fatal(problem.to_owned());
    }
    if traits.is_empty() {
        return;
    }
    let mut used = BTreeSet::new();
    for (trait_id, impls) in tcx.all_local_trait_impls(()) {
        if !traits.contains(trait_id) {
            continue;
        }
        let trait_name = tcx.item_name(*trait_id);
        for implementation in impls {
            let span = tcx.def_span(*implementation);
            let self_type = tcx
                .type_of(*implementation)
                .instantiate_identity()
                .skip_normalization();
            let ty::Adt(definition, _) = self_type.kind() else {
                reporter.error(span, format!("randomness: `impl {trait_name}` for `{self_type}`, which is not a named type: a blanket, reference or parameter self type is never approved (ADR 0013 section 3.8 rule 8)"));
                continue;
            };
            let self_name = tcx.item_name(definition.did()).to_string();
            let file = package_file(tcx, unit, span).unwrap_or_default();
            let approved = allowed_rng_impls(&unit.package, &file)
                .iter()
                .any(|allowed| {
                    allowed.trait_name == trait_name.as_str() && allowed.self_type == self_name
                });
            let key = impl_key(&unit.package, &file, trait_name.as_str(), &self_name);
            if approved && used.insert(key.clone()) {
                section.impls.push(key);
            } else {
                reporter.error(span, format!("randomness: `impl {trait_name} for {self_name}` is not an approved generator implementation, or is a second one of an approved pair (RNG_IMPL_SITES, ADR 0013 section 3.8 rule 8)"));
            }
        }
    }
}
