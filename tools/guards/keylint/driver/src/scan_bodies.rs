// SPDX-License-Identifier: AGPL-3.0-only
//! Every type the compiler assigned inside a body outside the adapter (SL-PS799 holder, RULE): the
//! type of every expression, pattern, binding and local, the generic arguments recorded for every
//! path and method call (`check::<PublicKey>(b)`, `TryInto::<PublicKey>::try_into`), the adjusted
//! types and the pattern adjustments. A body is identified by its root owner, so closures, async
//! blocks, constants, statics and inline constants are scanned with the item that holds them.

use crate::finder::{Finder, Finding};
use crate::keys::Reporter;
use crate::scope::Scope;
use rustc_data_structures::fx::FxIndexSet;
use rustc_hir::HirId;
use rustc_hir::def_id::LocalDefId;
use rustc_middle::ty::{TyCtxt, TypingEnv};
use rustc_span::Span;

/// Scans the typeck results of every body owner outside the adapter, and the types every coroutine
/// holds across an await point.
pub fn scan<'tcx>(
    tcx: TyCtxt<'tcx>,
    finder: &Finder,
    scope: &Scope,
    reporter: &mut Reporter<'tcx>,
) {
    let mut roots: FxIndexSet<LocalDefId> = FxIndexSet::default();
    for owner in tcx.hir_body_owners() {
        let root = tcx.typeck_root_def_id(owner.to_def_id()).expect_local();
        roots.insert(root);
        if tcx.is_coroutine(owner.to_def_id()) && !scope.is_inside(tcx, root) {
            scan_coroutine_witness(tcx, finder, reporter, owner, root);
        }
    }
    for root in roots {
        if scope.is_inside(tcx, root) {
            continue;
        }
        scan_body(tcx, finder, reporter, root);
    }
}

/// The types a coroutine keeps alive across `.await` (SL-PS799 holder: coroutine witness).
fn scan_coroutine_witness<'tcx>(
    tcx: TyCtxt<'tcx>,
    finder: &Finder,
    reporter: &mut Reporter<'tcx>,
    coroutine: LocalDefId,
    root: LocalDefId,
) {
    let typing_env = TypingEnv::post_analysis(tcx, root);
    let witness = tcx
        .coroutine_hidden_types(coroutine.to_def_id())
        .instantiate_identity()
        .skip_binder();
    match finder.check(tcx, typing_env, &witness.types) {
        Finding::Clean => {}
        Finding::Key(key) => reporter.error(tcx.def_span(coroutine), format!("libsignal key type `{key}` outside crates/crypto/src/keys (held across an await point); hold the adapter newtype instead (PS-785, PS-796)")),
        Finding::CannotNormalize(ty) => reporter.error(tcx.def_span(coroutine), format!("keylint: cannot normalize `{ty}` (held across an await point)")),
    }
}

fn scan_body<'tcx>(
    tcx: TyCtxt<'tcx>,
    finder: &Finder,
    reporter: &mut Reporter<'tcx>,
    root: LocalDefId,
) {
    let typeck = tcx.typeck(root);
    let typing_env = TypingEnv::post_analysis(tcx, root);
    if typeck.tainted_by_errors.is_some() {
        reporter.fatal(format!(
            "keylint: the body of `{}` is tainted by errors, so its types are not trustworthy",
            tcx.def_path_str(root)
        ));
        return;
    }
    let report = |reporter: &mut Reporter<'tcx>,
                  hir_id: HirId,
                  finding: Finding<'tcx>,
                  what: &str| {
        let span: Span = tcx.hir_span(hir_id);
        match finding {
            Finding::Clean => {}
            Finding::Key(key) => reporter.error(span, format!("libsignal key type `{key}` outside crates/crypto/src/keys ({what}); hold the adapter newtype instead (PS-785, PS-796)")),
            Finding::CannotNormalize(ty) => reporter.error(span, format!("keylint: cannot normalize `{ty}` ({what}), so it cannot be shown to be free of key types")),
        }
    };
    for (local_id, ty) in typeck.node_types().items_in_stable_order() {
        let hir_id = HirId {
            owner: typeck.hir_owner,
            local_id,
        };
        report(
            reporter,
            hir_id,
            finder.check(tcx, typing_env, &ty),
            "type of an expression, pattern or binding",
        );
        if let Some(arguments) = typeck.node_args_opt(hir_id) {
            report(
                reporter,
                hir_id,
                finder.check(tcx, typing_env, &arguments),
                "generic arguments of a path or method call",
            );
        }
    }
    for (local_id, adjustments) in typeck.adjustments().items_in_stable_order() {
        let hir_id = HirId {
            owner: typeck.hir_owner,
            local_id,
        };
        let targets: Vec<_> = adjustments
            .iter()
            .map(|adjustment| adjustment.target)
            .collect();
        report(
            reporter,
            hir_id,
            finder.check(tcx, typing_env, &targets),
            "adjusted type",
        );
    }
    // On stable Rust every peeled type is a reference to something that lies inside the type of the
    // pattern, which the node types above already cover, so no fixture can reach this channel alone (it
    // is equivalent to its removal on the pinned nightly). It stays as a guard for a later compiler that
    // peels more than references (deref patterns), where it would be the only place to see the type.
    for (local_id, types) in typeck.pat_adjustments().items_in_stable_order() {
        let hir_id = HirId {
            owner: typeck.hir_owner,
            local_id,
        };
        report(
            reporter,
            hir_id,
            finder.check(tcx, typing_env, types),
            "type behind a pattern",
        );
    }
}
