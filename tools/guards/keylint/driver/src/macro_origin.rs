// SPDX-License-Identifier: AGPL-3.0-only
//! The macro-origin rule (PS-855, holder H-MO of SL-HOLD855): every macro that expands in a unit of a
//! workspace member and is neither defined in the unit nor in `core`, `alloc` or `std` of the sysroot
//! must resolve, by the file that defines it, to a reviewed row of `expanded-macro-crates.toml`
//! (name, exact version, registry source, lock checksum).
//!
//! It reads the compiler's own expansion records, like the key adapter rule ([`crate::expansions`]),
//! for the whole unit: every bang macro, attribute and derive, and every link of an expansion chain (a
//! macro that calls a macro leaves one record per call, whatever its output looks like after `cfg`
//! stripping). So a macro that rustc has resolved is judged by its definition, however the member
//! named it (a re-export, a rename, a glob import, a path call, a `$crate` path inside another macro).
//! Nothing is decided by a macro's name or by the member's text.
//!
//! The unit files the crates it saw ([`MacroSection`]); the helper judges the union of every run for
//! stale and closure rows ([`pigeon_keylint_support::macro_origin::union_problems`]).

use crate::config::{MacroOrigin, Settings};
use crate::keys::Reporter;
use crate::origin::is_sysroot_macro;
use pigeon_keylint_support::expansions::local_expansion_count;
use pigeon_keylint_support::macro_origin::rows::ROWS_TEXT;
use pigeon_keylint_support::macro_origin::{
    Expanded, Lock, MacroSection, Rows, judge as judge_expansion, resolve,
};
use pigeon_keylint_support::trust::cargo_home;
use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;
use rustc_span::FileName;
use rustc_span::hygiene::{ExpnKind, LocalExpnId, MacroKind, debug_hygiene_data};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What the rule reads once per unit.
struct Inputs {
    rows: Rows,
    lock: Lock,
    cargo_home: PathBuf,
}

impl Inputs {
    fn load(root: &Path) -> Result<Self, String> {
        let rows = Rows::shipped().map_err(|error| error.to_string())?;
        let lock = Lock::read(root).map_err(|error| error.to_string())?;
        let cargo_home = cargo_home(
            std::env::var_os("CARGO_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
        .map_err(|error| error.to_string())?;
        Ok(Self {
            rows,
            lock,
            cargo_home,
        })
    }
}

/// The real file that defines `definition`, or why it has none.
fn definition_file(tcx: TyCtxt<'_>, definition: DefId) -> Result<PathBuf, String> {
    match tcx
        .sess
        .source_map()
        .span_to_filename(tcx.def_span(definition))
    {
        FileName::Real(real) => real
            .local_path()
            .map(Path::to_path_buf)
            .ok_or_else(|| "its source file is remapped".to_owned()),
        _ => Err("its source file is not a real file".to_owned()),
    }
}

/// What the judgement of one macro definition found.
enum Verdict {
    /// A macro of the unit itself or of the sysroot: nothing to record.
    Skip,
    /// A registry crate, with the rows' problems with it (none when it is reviewed).
    Crate(Expanded, Vec<String>),
    /// A definition that resolves to no locked registry crate.
    Refused(Vec<String>),
}

/// Judges one macro definition by the file that defines it.
fn classify(tcx: TyCtxt<'_>, inputs: &Inputs, definition: DefId) -> Verdict {
    if definition.is_local() || is_sysroot_macro(tcx, definition) {
        return Verdict::Skip;
    }
    let name = tcx.item_name(definition);
    let krate = tcx.crate_name(definition.krate);
    let file = match definition_file(tcx, definition) {
        Ok(file) => file,
        Err(why) => {
            return Verdict::Refused(vec![format!(
                "the macro `{name}` of the crate `{krate}` has no judgeable origin: {why}"
            )]);
        }
    };
    let origin = match resolve(&file, &inputs.cargo_home, &inputs.lock) {
        Ok(origin) => origin,
        Err(why) => {
            return Verdict::Refused(vec![format!(
                "the macro `{name}` of the crate `{krate}` is not defined in a locked registry crate (a path, git, patched, vendored, generated or member definition is refused): {why}"
            )]);
        }
    };
    let proc_macro = tcx.used_crate_source(definition.krate).dylib.is_some();
    let found = Expanded::new(origin, proc_macro);
    let problems = judge_expansion(&inputs.rows, &found)
        .into_iter()
        .map(|problem| format!("the macro `{name}`: {problem}"))
        .collect();
    Verdict::Crate(found, problems)
}

/// Enumerates and judges every local expansion of the unit; errors are emitted at the call sites.
pub fn run<'tcx>(
    tcx: TyCtxt<'tcx>,
    settings: &Settings,
    reporter: &mut Reporter<'tcx>,
) -> MacroSection {
    let judging = settings.macro_origin != MacroOrigin::Collect;
    let mut section = MacroSection::empty(ROWS_TEXT);
    section.judged = judging;
    let inputs = match Inputs::load(&settings.root) {
        Ok(inputs) => inputs,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot read the macro-origin inputs: {message}"
            ));
            return section;
        }
    };
    let count = match local_expansion_count(&debug_hygiene_data(false)) {
        Ok(count) => count,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot enumerate the macro expansions: {message}"
            ));
            return section;
        }
    };
    section.local_expansions = count;
    let mut seen: BTreeSet<Expanded> = BTreeSet::new();
    for index in 0..count {
        let data = LocalExpnId::from_u32(index).expn_data();
        if !matches!(data.kind, ExpnKind::Macro(..)) {
            continue;
        }
        let Some(definition) = data.macro_def_id else {
            // A derive helper attribute (`#[error(..)]`, `#[prost(..)]`) or a built-in attribute is
            // recorded as an attribute expansion without a definition: it is inert, the derive that
            // reads it is its own record. Any other kind without a definition cannot be judged.
            if judging && !matches!(data.kind, ExpnKind::Macro(MacroKind::Attr, _)) {
                reporter.error(
                    data.call_site,
                    "keylint: a macro expansion has no macro definition, so its origin cannot be judged"
                        .to_owned(),
                );
            }
            continue;
        };
        let (found, problems) = match classify(tcx, &inputs, definition) {
            Verdict::Skip => continue,
            Verdict::Crate(found, problems) => (Some(found), problems),
            Verdict::Refused(problems) => (None, problems),
        };
        if let Some(found) = found {
            seen.insert(found);
        }
        if judging {
            for problem in problems {
                reporter.error(data.call_site, format!("keylint: macro origin: {problem}"));
            }
        }
    }
    section.expanded = seen.into_iter().collect();
    section
}
