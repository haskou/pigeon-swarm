// SPDX-License-Identifier: AGPL-3.0-only
//! What a pinned node contains (PS-833 rule A1 and the digest of SL-PS833-holder A1): the HIR of the
//! covered node is walked, every span in it must be the node's own source text or come from the
//! standard library (`std`, `core`, `alloc` macros read from the sysroot) or from the desugarings of
//! `?`, `.await`, `for` and ranges; and every definition a path or method call resolves to is collected so the
//! digest also moves when a `use other as callee;` outside the node swaps what the same text calls.
//!
//! A macro of this workspace or of a dependency inside the node could gain a banned call in its body
//! while the node's text and digest stay the same; refusing the macro closes that. `include!` and its
//! siblings load code the digest never read, so they are refused even though they are standard macros.

use crate::expansions::is_sysroot_macro;
use pigeon_keylint_support::suppressions::node_digest;
use rustc_attr_ir::LangItem;
use rustc_hir::def::Res;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{AmbigArg, BodyId, HirId};
use rustc_hir::{
    Arm, Block, Expr, ExprKind, ImplItem, Item, LetStmt, Pat, QPath, Stmt, TraitItem, Ty,
};
use rustc_middle::hir::nested_filter::All;
use rustc_middle::ty::{TyCtxt, TypeckResults};
use rustc_span::hygiene::{DesugaringKind, ExpnKind};
use rustc_span::{Span, Symbol};
use std::collections::BTreeSet;

/// The macros of the standard library that load a file at compile time.
const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// The core range types and the constructor of `a..=b` that the desugaring of a range may resolve to
/// (SL-PS833 Q2 condition (i)): `a..b` is a struct literal of `Range`, `a..=b` is a call of
/// `RangeInclusive::new`. Every other definition inside the desugared part is refused; the operands keep
/// their own spans and are audited like any other code.
const RANGE_LANG_ITEMS: [LangItem; 7] = [
    LangItem::Range,
    LangItem::RangeFrom,
    LangItem::RangeFull,
    LangItem::RangeInclusiveStruct,
    LangItem::RangeInclusiveNew,
    LangItem::RangeTo,
    LangItem::RangeToInclusive,
];

/// What the walk of a node found.
pub struct Audit {
    /// The definitions the node's paths and method calls resolve to, as definition path strings.
    pub resolved: BTreeSet<String>,
    /// Why a part of the node is not its own text or standard-library code; empty when clean.
    pub foreign_code: BTreeSet<String>,
}

/// The node to walk.
pub enum Node<'tcx> {
    /// A `let` statement or an expression statement: the typeck results of its owner apply.
    Stmt(&'tcx Stmt<'tcx>, HirId),
    /// A free `fn`.
    Item(&'tcx Item<'tcx>),
    /// A `fn` of an impl block.
    ImplItem(&'tcx ImplItem<'tcx>),
    /// A trait `fn` with a default body.
    TraitItem(&'tcx TraitItem<'tcx>),
}

struct Walker<'tcx> {
    tcx: TyCtxt<'tcx>,
    /// The source span of the covered node: every part of it must lie inside.
    node: Span,
    results: Option<&'tcx TypeckResults<'tcx>>,
    audit: Audit,
}

/// Walks `node` and returns what it resolves to and what in it is foreign.
pub fn audit<'tcx>(tcx: TyCtxt<'tcx>, node: &Node<'tcx>) -> Audit {
    let node_span = match node {
        Node::Stmt(statement, _) => statement.span,
        Node::Item(item) => item.span,
        Node::ImplItem(item) => item.span,
        Node::TraitItem(item) => item.span,
    };
    let mut walker = Walker {
        tcx,
        node: node_span,
        results: None,
        audit: Audit {
            resolved: BTreeSet::new(),
            foreign_code: BTreeSet::new(),
        },
    };
    match node {
        Node::Stmt(statement, owner_member) => {
            walker.results = Some(tcx.typeck(owner_member.owner.def_id));
            walker.visit_stmt(statement);
        }
        Node::Item(item) => walker.visit_item(item),
        Node::ImplItem(item) => walker.visit_impl_item(item),
        Node::TraitItem(item) => walker.visit_trait_item(item),
    }
    walker.audit
}

/// The digest of a node from its source text and what it resolves to.
pub fn digest(text: &str, audit: &Audit) -> String {
    node_digest(text, &audit.resolved)
}

impl Walker<'_> {
    fn refuse(&mut self, why: String) {
        self.audit.foreign_code.insert(why);
    }

    /// Judges where a span comes from: the expansion chain, and the place in the source. A part of the
    /// node that sits outside the node's own text is code the digest never read, whatever macro (or
    /// `include!`, which keeps the spans of the loaded file) put it there.
    fn span(&mut self, span: Span) {
        if span.is_dummy() || !self.node.contains(span.source_callsite()) {
            self.refuse(
                "a part of the node is not written in the node's own source text".to_owned(),
            );
        }
        let mut context = span.ctxt();
        while !context.is_root() {
            let data = context.outer_expn_data();
            match data.kind {
                ExpnKind::Root => break,
                ExpnKind::Macro(_, name) => self.macro_expansion(name, data.macro_def_id),
                ExpnKind::AstPass(pass) => {
                    self.refuse(format!(
                        "a compiler pass ({pass:?}) generated code in the node"
                    ));
                }
                ExpnKind::Desugaring(kind) => self.desugaring(kind),
            }
            context = data.call_site.ctxt();
        }
    }

    fn macro_expansion(&mut self, name: Symbol, definition: Option<rustc_hir::def_id::DefId>) {
        let Some(definition) = definition else {
            self.refuse(format!("the macro `{name}` has no definition to judge"));
            return;
        };
        if !is_sysroot_macro(self.tcx, definition) {
            self.refuse(format!(
                "the macro `{name}` is not a macro of the standard library"
            ));
        } else if INCLUDE_MACROS.contains(&name.as_str()) {
            self.refuse(format!("`{name}!` loads code the digest does not cover"));
        }
    }

    /// The desugarings that are the compiler's own rewrite of `?`, `.await` and `for`.
    fn desugaring(&mut self, kind: DesugaringKind) {
        match kind {
            // `?`, `.await` and `for` are the compiler's own rewrite of the node's text; the paths they
            // call resolve into the digest. `a..b` is a struct literal of the range type (`RangeExpr`)
            // and runs nothing of its own: real pinned sites (`argon2id`) contain ranges.
            DesugaringKind::QuestionMark
            | DesugaringKind::Await
            | DesugaringKind::ForLoop
            | DesugaringKind::RangeExpr => {}
            DesugaringKind::TryBlock
            | DesugaringKind::YeetExpr
            | DesugaringKind::OpaqueTy
            | DesugaringKind::Async
            | DesugaringKind::WhileLoop
            | DesugaringKind::BoundModifier
            | DesugaringKind::Contract
            | DesugaringKind::PatTyRange
            | DesugaringKind::FormatLiteral { .. } => {
                self.refuse(format!(
                    "a desugaring ({kind:?}) other than `?`, `await`, `for` and a range"
                ));
            }
        }
    }

    /// Records one resolved definition as `<crate name>::<definition path>`. `def_path_str` prints no
    /// crate name for the local crate, so a local `crate::foo::bar` and an extern `foo::bar` would give
    /// the same text and a deleted `use crate::foo;` outside the node could swap one for the other under
    /// an unchanged digest (SL-PS833 F2). The verbose path keeps the impl disambiguators.
    fn resolve(&mut self, definition: rustc_hir::def_id::DefId) {
        let crate_name = self.tcx.crate_name(definition.krate);
        let path = self.tcx.def_path(definition).to_string_no_crate_verbose();
        self.audit
            .resolved
            .insert(format!("{crate_name}::{}", path.trim_start_matches("::")));
    }

    /// Records what the path at `span` resolves to. Inside the desugared part of a range the
    /// definition must be a core range lang item.
    fn resolve_at(&mut self, definition: rustc_hir::def_id::DefId, span: Span) {
        if span.is_desugaring(DesugaringKind::RangeExpr)
            && !RANGE_LANG_ITEMS
                .iter()
                .any(|item| self.tcx.is_lang_item(definition, *item))
        {
            self.refuse(format!(
                "the desugaring of a range resolves to `{}`, which is not a core range lang item",
                self.tcx.def_path_str(definition)
            ));
        }
        self.resolve(definition);
    }

    fn resolution(&mut self, resolution: Res, span: Span) {
        if let Res::Def(_, definition) = resolution {
            self.resolve_at(definition, span);
        }
    }
}

impl<'tcx> Visitor<'tcx> for Walker<'tcx> {
    type NestedFilter = All;

    fn maybe_tcx(&mut self) -> TyCtxt<'tcx> {
        self.tcx
    }

    fn visit_nested_body(&mut self, id: BodyId) -> Self::Result {
        let owner = self.tcx.hir_body_owner_def_id(id);
        let before = self.results.replace(self.tcx.typeck(owner));
        intravisit::walk_body(self, self.tcx.hir_body(id));
        self.results = before;
    }

    fn visit_item(&mut self, item: &'tcx Item<'tcx>) -> Self::Result {
        self.span(item.span);
        intravisit::walk_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'tcx ImplItem<'tcx>) -> Self::Result {
        self.span(item.span);
        intravisit::walk_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'tcx TraitItem<'tcx>) -> Self::Result {
        self.span(item.span);
        intravisit::walk_trait_item(self, item);
    }

    fn visit_stmt(&mut self, statement: &'tcx Stmt<'tcx>) -> Self::Result {
        self.span(statement.span);
        intravisit::walk_stmt(self, statement);
    }

    fn visit_local(&mut self, local: &'tcx LetStmt<'tcx>) -> Self::Result {
        self.span(local.span);
        intravisit::walk_local(self, local);
    }

    fn visit_block(&mut self, block: &'tcx Block<'tcx>) -> Self::Result {
        self.span(block.span);
        intravisit::walk_block(self, block);
    }

    fn visit_arm(&mut self, arm: &'tcx Arm<'tcx>) -> Self::Result {
        self.span(arm.span);
        intravisit::walk_arm(self, arm);
    }

    fn visit_pat(&mut self, pattern: &'tcx Pat<'tcx>) -> Self::Result {
        self.span(pattern.span);
        intravisit::walk_pat(self, pattern);
    }

    fn visit_ty(&mut self, ty: &'tcx Ty<'tcx, AmbigArg>) -> Self::Result {
        self.span(ty.span);
        intravisit::walk_ty(self, ty);
    }

    fn visit_expr(&mut self, expression: &'tcx Expr<'tcx>) -> Self::Result {
        self.span(expression.span);
        if let ExprKind::MethodCall(..) = expression.kind
            && let Some(results) = self.results
            && let Some(definition) = results.type_dependent_def_id(expression.hir_id)
        {
            self.resolve_at(definition, expression.span);
        }
        intravisit::walk_expr(self, expression);
    }

    fn visit_qpath(&mut self, path: &'tcx QPath<'tcx>, id: HirId, span: Span) -> Self::Result {
        self.span(span);
        match (path, self.results) {
            (QPath::Resolved(_, resolved), _) => self.resolution(resolved.res, span),
            (QPath::TypeRelative(..), Some(results)) => {
                if let Some((_, definition)) = results.type_dependent_def(id) {
                    self.resolve_at(definition, span);
                }
            }
            (QPath::TypeRelative(..), None) => {}
        }
        intravisit::walk_qpath(self, path, id);
    }
}
