// SPDX-License-Identifier: AGPL-3.0-only
//! The rule applied to one analysed unit: the suppression-site rule. It emits its findings through a
//! [`Reporter`]. (Which macros a member may invoke is judged by the census, `tools/guards/key-bans/census.sh`.)

use crate::config::Settings;
use crate::suppressions;
use crate::unit::Unit;
use pigeon_keylint_support::location;
use pigeon_keylint_support::suppressions::SuppressionSection;
use rustc_middle::ty::TyCtxt;
use rustc_span::{FileName, Span};
use std::collections::BTreeSet;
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
        // The same file named relative to the working directory and by its absolute path is one file:
        // key by the normalized path.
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

/// What one analysed unit reports: the errors it emitted and the facts of the suppression-site rule.
pub struct Outcome {
    /// How many errors the rules emitted.
    pub violations: u32,
    /// The suppression sites and the parser counts of the unit.
    pub suppressions: SuppressionSection,
}

/// Applies the rules to one analysed unit.
pub fn run(tcx: TyCtxt<'_>, settings: &Settings, unit: &Unit) -> Outcome {
    let mut reporter = Reporter::new(tcx, unit.base.clone());
    let suppressions = suppressions::run(tcx, settings, unit, &mut reporter);
    Outcome {
        violations: reporter.count,
        suppressions,
    }
}
