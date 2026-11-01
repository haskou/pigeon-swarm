// SPDX-License-Identifier: AGPL-3.0-only
//! The suppression-site rule (PS-833, SL-PS833-holder): which attributes may silence the
//! `disallowed_methods` and `disallowed_types` lists of `clippy.toml`.
//!
//! The driver collects facts and the compiler-free `pigeon_keylint_support::suppressions` decides:
//!
//! - [`hir`] reads the attribute map of every HIR owner of the unit (complete by construction: after
//!   `cfg`, `cfg_attr` and macro expansion) and files one entry per lint entry that names a guarded
//!   lint, an old name or a group, with the kind of node it covers, its owner and the digest of that
//!   node ([`node_audit`] walks the node);
//! - [`source`] parses every row file of the unit's package with the compiler's lexer, whatever its
//!   `cfg`, and counts the suppressions it finds, which also covers the branches the HIR never sees.
//!
//! Each entry is judged at once by [`UnitJudge`] and an error is emitted at the attribute; the
//! `suppression-sites` check of the helper judges the same facts again over every unit and run (the
//! stale rows, the parser counts, the pinned compiler).

mod hir;
mod node_audit;
mod source;

use crate::config::Settings;
use crate::keys::Reporter;
use crate::unit::Unit;
use pigeon_keylint_support::suppressions::{SuppressionSection, UnitJudge};
use rustc_middle::ty::TyCtxt;

/// The commit hash of the rustc this driver was built against (recorded by `build.rs`).
const BUILT_WITH: &str = env!("KEYLINT_BUILT_WITH");

/// Collects and judges the suppression sites of one analysed unit.
pub fn run<'tcx>(
    tcx: TyCtxt<'tcx>,
    settings: &Settings,
    unit: &Unit,
    reporter: &mut Reporter<'tcx>,
) -> SuppressionSection {
    let mut section = SuppressionSection::empty(BUILT_WITH, &settings.rows_text);
    let found = hir::entries(tcx, unit, reporter);
    let mut judge = UnitJudge::new(&settings.table, &unit.package);
    for (entry, span) in found {
        let problems = judge.judge(&entry);
        if !problems.is_empty() {
            reporter.error(
                span,
                format!("keylint: suppression site: {}", problems.join("; ")),
            );
        }
        section.entries.push(entry);
    }
    section.parsed = source::scan(tcx, settings, unit, reporter);
    section
}
