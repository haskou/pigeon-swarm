// SPDX-License-Identifier: AGPL-3.0-only
//! The types an item declares, outside the adapter (SL-PS799 holder, RULE, per item): fields, aliases,
//! constants, statics, associated types, function signatures, `impl` headers, generic defaults,
//! where-clauses and the hidden types of `impl Trait`.

use crate::finder::{Finder, Finding};
use crate::keys::Reporter;
use crate::scope::Scope;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::LocalDefId;
use rustc_middle::ty::{GenericParamDefKind, TyCtxt, TypeVisitable, TypingEnv};

/// Scans every HIR owner that is not in the adapter.
pub fn scan<'tcx>(
    tcx: TyCtxt<'tcx>,
    finder: &Finder,
    scope: &Scope,
    reporter: &mut Reporter<'tcx>,
) {
    for owner in tcx.hir_crate_items(()).owners() {
        let definition = owner.def_id;
        if scope.is_inside(tcx, definition) {
            continue;
        }
        let kind = tcx.def_kind(definition.to_def_id());
        if has_generics(kind) {
            Item {
                tcx,
                finder,
                definition,
                kind,
                typing_env: TypingEnv::post_analysis(tcx, definition),
            }
            .scan(reporter);
        }
    }
}

/// The kinds of definition that carry generics and where-clauses; asking any other kind (the crate root,
/// modules, uses) for its generics is a compiler error.
fn has_generics(kind: DefKind) -> bool {
    matches!(
        kind,
        DefKind::Struct
            | DefKind::Union
            | DefKind::Enum
            | DefKind::TyAlias
            | DefKind::Fn
            | DefKind::AssocFn
            | DefKind::Impl { .. }
            | DefKind::Trait
            | DefKind::TraitAlias
            | DefKind::OpaqueTy
            | DefKind::AssocTy
            | DefKind::Const
            | DefKind::AssocConst
            | DefKind::Static { .. }
    )
}

/// One item being scanned.
struct Item<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    finder: &'a Finder,
    definition: LocalDefId,
    kind: DefKind,
    typing_env: TypingEnv<'tcx>,
}

impl<'tcx> Item<'_, 'tcx> {
    fn scan(&self, reporter: &mut Reporter<'tcx>) {
        self.scan_declared_types(reporter);
        self.scan_bounds_and_defaults(reporter);
    }

    /// Looks at `value` and reports what it holds; `what` names the place for the message.
    fn check<T: TypeVisitable<TyCtxt<'tcx>>>(
        &self,
        reporter: &mut Reporter<'tcx>,
        value: &T,
        what: &str,
    ) {
        let span = self.tcx.def_span(self.definition);
        let name = self.tcx.def_path_str(self.definition);
        match self.finder.check(self.tcx, self.typing_env, value) {
            Finding::Clean => {}
            Finding::Key(key) => reporter.error(
                span,
                format!(
                    "libsignal key type `{key}` outside crates/crypto/src/keys ({what} of `{name}`); hold the adapter newtype instead (PS-785, PS-796)"
                ),
            ),
            Finding::CannotNormalize(ty) => reporter.error(span, format!("keylint: cannot normalize `{ty}` ({what} of `{name}`)")),
        }
    }

    /// Fields, aliases, constants, statics, associated types, signatures and `impl` headers.
    fn scan_declared_types(&self, reporter: &mut Reporter<'tcx>) {
        let tcx = self.tcx;
        let did = self.definition.to_def_id();
        match self.kind {
            DefKind::Struct | DefKind::Union | DefKind::Enum => {
                for field in tcx.adt_def(did).all_fields() {
                    self.check(
                        reporter,
                        &tcx.type_of(field.did).instantiate_identity(),
                        "field",
                    );
                }
            }
            DefKind::TyAlias
            | DefKind::Const
            | DefKind::Static { .. }
            | DefKind::AssocConst
            | DefKind::OpaqueTy => {
                self.check(
                    reporter,
                    &tcx.type_of(did).instantiate_identity(),
                    "declared type",
                );
            }
            DefKind::AssocTy if tcx.impl_of_assoc(did).is_some() => {
                self.check(
                    reporter,
                    &tcx.type_of(did).instantiate_identity(),
                    "associated type",
                );
            }
            DefKind::Fn | DefKind::AssocFn => {
                self.check(
                    reporter,
                    &tcx.fn_sig(did).instantiate_identity(),
                    "signature",
                );
            }
            DefKind::Impl { .. } => {
                self.check(
                    reporter,
                    &tcx.type_of(did).instantiate_identity(),
                    "impl self type",
                );
                if let Some(header) = tcx.impl_opt_trait_ref(did) {
                    self.check(
                        reporter,
                        &header.instantiate_identity(),
                        "impl trait reference",
                    );
                }
            }
            _ => {}
        }
    }

    /// Bounds of associated and opaque types, defaults of generic parameters, and where-clauses.
    fn scan_bounds_and_defaults(&self, reporter: &mut Reporter<'tcx>) {
        let tcx = self.tcx;
        let did = self.definition.to_def_id();
        let bounded = self.kind == DefKind::OpaqueTy
            || (self.kind == DefKind::AssocTy && tcx.impl_of_assoc(did).is_none());
        if bounded {
            for bound in tcx.explicit_item_bounds(did).iter_identity_copied() {
                let (clause, _) = bound.skip_normalization();
                self.check(reporter, &clause, "bound of an associated or opaque type");
            }
        }
        for parameter in &tcx.generics_of(did).own_params {
            if matches!(
                parameter.kind,
                GenericParamDefKind::Type {
                    has_default: true,
                    ..
                }
            ) {
                self.check(
                    reporter,
                    &tcx.type_of(parameter.def_id).instantiate_identity(),
                    "generic parameter default",
                );
            }
        }
        for (clause, _) in tcx.clauses_of(did).clauses {
            self.check(reporter, clause, "where-clause");
        }
    }
}
