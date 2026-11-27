// SPDX-License-Identifier: AGPL-3.0-only
//! What the body and item scans need from a rule: which finder judges a body or an item, and
//! the words of the error. The key rule and the generator rule V share the scans through it, so a
//! channel added to the scans is a channel of both.

use crate::finder::Finder;
use rustc_hir::def_id::LocalDefId;
use rustc_middle::ty::{Ty, TyCtxt};

/// A rule over the types of bodies and items.
pub trait Rule {
    /// The finder that judges the body whose typeck root is `root`, or `None` when the rule does not
    /// judge that body (the key adapter for the key rule, a draw function for rule V).
    fn body_finder(&self, tcx: TyCtxt<'_>, root: LocalDefId) -> Option<&Finder>;

    /// The finder that judges the declared types of `item`, or `None` when the rule does not judge it.
    fn item_finder(&self, tcx: TyCtxt<'_>, item: LocalDefId) -> Option<&Finder>;

    /// The error for a forbidden type `found`; `place` says where it was met.
    fn found(&self, found: Ty<'_>, place: &str) -> String;

    /// The error for a type that could not be normalized, so the rule cannot judge it.
    fn cannot_normalize(&self, ty: Ty<'_>, place: &str) -> String;
}
