// SPDX-License-Identifier: AGPL-3.0-only
//! The file rule for the items of the key adapter module (PS-796 criterion 11): an item that belongs to
//! the module `keys` must be written in a file of `src/keys`. A `#[path = "../x.rs"] mod m;` or an
//! `include!` puts code under the module that the reviewed digest of `src/keys` does not cover.
//!
//! One error per crossing, not per item: a module whose file lies outside is reported at its declaration,
//! and an item written outside (an `include!`d item) is reported when its parent is written inside.

use crate::keys::Reporter;
use crate::scope::Scope;
use rustc_hir::def_id::LocalDefId;
use rustc_hir::{ItemKind, OwnerId};
use rustc_middle::ty::TyCtxt;
use rustc_span::Span;

/// The span of the content of `owner`: the file of a module, the definition of anything else.
fn content_span(tcx: TyCtxt<'_>, owner: LocalDefId) -> Span {
    let node = tcx.hir_node_by_def_id(owner);
    if let rustc_hir::Node::Item(item) = node
        && let ItemKind::Mod(_, module) = item.kind
    {
        return module.spans.inner_span;
    }
    tcx.def_span(owner).source_callsite()
}

/// Reports the owners below the adapter module whose code is written outside `src/keys`.
pub fn check(tcx: TyCtxt<'_>, scope: &Scope, reporter: &mut Reporter<'_>) {
    let items = tcx.hir_crate_items(());
    let owners: Vec<OwnerId> = items
        .free_items()
        .map(|id| id.owner_id)
        .chain(items.trait_items().map(|id| id.owner_id))
        .chain(items.impl_items().map(|id| id.owner_id))
        .chain(items.foreign_items().map(|id| id.owner_id))
        .collect();
    for owner in owners {
        let def_id = owner.def_id;
        if !scope.in_adapter_module(tcx, def_id) {
            continue;
        }
        let parent = tcx.local_parent(def_id);
        let parent_inside = scope.module() == Some(def_id)
            || (scope.in_adapter_module(tcx, parent)
                && scope.span_file_inside(tcx, content_span(tcx, parent)));
        let own_span = content_span(tcx, def_id);
        let is_module = matches!(tcx.hir_node_by_def_id(def_id), rustc_hir::Node::Item(item) if matches!(item.kind, ItemKind::Mod(..)));
        if scope.span_file_inside(tcx, own_span) {
            continue;
        }
        if is_module {
            reporter.error(
                tcx.def_span(def_id),
                "keylint: a module of the key adapter is loaded from a file outside src/keys (`#[path]`), which the reviewed digest does not cover".to_owned(),
            );
        } else if parent_inside {
            reporter.error(
                tcx.def_span(def_id),
                "keylint: an item of the key adapter is written in a file outside src/keys (`include!`), which the reviewed digest does not cover".to_owned(),
            );
        }
    }
}
