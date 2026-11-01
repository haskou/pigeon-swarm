// SPDX-License-Identifier: AGPL-3.0-only
//! The HIR pass of the suppression-site rule: every `allow`, `expect` and `warn` entry of the unit that
//! names a guarded lint, an old name of one or a group that contains one.
//!
//! On the pinned compiler a lint level is always an `Unparsed` attribute (`rustc_lint::levels` reads it
//! through `name()` and `meta_item_list()`, which are `None` for a `Parsed` one). The `match` on
//! [`Attribute`] below names both variants; a `Parsed` attribute whose variant is named like a lint
//! level stops the run, so a compiler that starts parsing them cannot hide them from this pass.

use super::node_audit::{self, Node as Audited};
use crate::keys::Reporter;
use crate::unit::Unit;
use pigeon_keylint_support::location;
use pigeon_keylint_support::pinned_sites::NodeKind;
use pigeon_keylint_support::suppressions::{
    Entry, LEVEL_ATTRIBUTES, LintClass, classify_lint_path, parsed_attribute_hides_a_lint_level,
};
use rustc_ast::{AttrStyle, LitKind, MetaItemInner, MetaItemKind};
use rustc_attr_ir::Attribute;
use rustc_hir::{HirId, ImplItemKind, ItemKind, Node, StmtKind, TraitFn, TraitItemKind};
use rustc_middle::ty::TyCtxt;
use rustc_span::{FileName, Span, sym};
use std::path::PathBuf;

/// What an attribute is attached to: its kind, the span of the node and how to walk it.
struct Covered<'tcx> {
    kind: NodeKind,
    span: Span,
    walk: Option<Audited<'tcx>>,
}

impl Covered<'_> {
    fn other(kind: NodeKind, span: Span) -> Self {
        Self {
            kind,
            span,
            walk: None,
        }
    }
}

/// Every entry of the unit, in a stable order, with the span of its attribute.
pub fn entries<'tcx>(
    tcx: TyCtxt<'tcx>,
    unit: &Unit,
    reporter: &mut Reporter<'tcx>,
) -> Vec<(Entry, Span)> {
    let mut found: Vec<(Entry, Span)> = Vec::new();
    for owner in tcx.hir_crate_items(()).owners() {
        let attributes = tcx.hir_attr_map(owner);
        for (local_id, list) in attributes.map.iter() {
            let hir_id = HirId {
                owner,
                local_id: *local_id,
            };
            if is_statement_alias(tcx, hir_id, list) {
                continue;
            }
            for attribute in *list {
                match attribute {
                    Attribute::Unparsed(item) => {
                        let written = Written {
                            attribute,
                            span: item.span,
                            style: item.style,
                        };
                        entries_of(tcx, unit, hir_id, &written, &mut found, reporter);
                    }
                    Attribute::Parsed(kind) => {
                        let text = format!("{kind:?}");
                        if parsed_attribute_hides_a_lint_level(&text) {
                            reporter.fatal(format!(
                                "keylint: a parsed attribute looks like a lint level ({}); the suppression pass reads only unparsed ones, so the pinned compiler's attribute handling changed",
                                text.chars().take(60).collect::<String>()
                            ));
                        }
                    }
                }
            }
        }
    }
    found.sort_by(|(left, _), (right, _)| {
        (&left.file, left.start, &left.lint).cmp(&(&right.file, right.start, &right.lint))
    });
    found
}

/// On the pinned compiler the attribute map holds the attributes of a `let` statement or an expression
/// statement twice: under the `Stmt` and under the `LetStmt` or `Expr` it holds (found with the probe of
/// the fixtures, PS-833 A9). The child is the carrier the rule judges; the statement's copy is skipped
/// only when every attribute of it is also on the child, so an attribute that only a statement carries
/// is still seen (as an `OtherStatement`, which no row admits).
fn is_statement_alias(tcx: TyCtxt<'_>, hir_id: HirId, list: &[Attribute]) -> bool {
    let Node::Stmt(stmt) = tcx.hir_node(hir_id) else {
        return false;
    };
    let child = match stmt.kind {
        StmtKind::Let(local) => local.hir_id,
        StmtKind::Expr(expression) | StmtKind::Semi(expression) => expression.hir_id,
        StmtKind::Item(_) => return false,
    };
    let carried = tcx.hir_attrs(child);
    list.iter().all(|attribute| match attribute {
        Attribute::Unparsed(item) => carried
            .iter()
            .any(|other| matches!(other, Attribute::Unparsed(twin) if twin.span == item.span)),
        Attribute::Parsed(_) => true,
    })
}

/// The level of an attribute that lowers a lint: `allow`, `expect`, `warn` (and `force_warn`, which is
/// no attribute on the pinned compiler). `deny` and `forbid` raise a level and are not suppressions.
fn level_of(attribute: &Attribute) -> Option<&'static str> {
    let name = attribute.name()?;
    LEVEL_ATTRIBUTES
        .iter()
        .copied()
        .find(|level| *level == name.as_str())
}

/// What the entries of one attribute share: the node it covers and what the node holds.
struct Described {
    kind: NodeKind,
    owner: String,
    digest: String,
    foreign_code: Vec<String>,
}

/// An attribute as written: the attribute, its span and whether it is an inner attribute.
struct Written<'a> {
    attribute: &'a Attribute,
    span: Span,
    style: AttrStyle,
}

fn entries_of<'tcx>(
    tcx: TyCtxt<'tcx>,
    unit: &Unit,
    hir_id: HirId,
    written: &Written<'_>,
    found: &mut Vec<(Entry, Span)>,
    reporter: &mut Reporter<'tcx>,
) {
    let Written {
        attribute,
        span: attribute_span,
        style,
    } = *written;
    let Some(level) = level_of(attribute) else {
        return;
    };
    let Some(meta_items) = attribute.meta_item_list() else {
        return;
    };
    let reason = meta_items.iter().any(|entry| {
        entry.meta_item().is_some_and(|meta| {
            meta.path == sym::reason
                && matches!(&meta.kind, MetaItemKind::NameValue(value) if matches!(value.kind, LitKind::Str(text, _) if !text.as_str().trim().is_empty()))
        })
    });
    let mut described: Option<Described> = None;
    for entry in &meta_items {
        let MetaItemInner::MetaItem(meta) = entry else {
            continue;
        };
        if !matches!(meta.kind, MetaItemKind::Word) {
            continue;
        }
        // Segment names, never the printed path: a raw identifier prints as `r#disallowed_methods`
        // but is the same lint (PS-220).
        let lint = meta
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.name.as_str())
            .collect::<Vec<_>>()
            .join("::");
        if classify_lint_path(&lint) == LintClass::Other {
            continue;
        }
        let node = described.get_or_insert_with(|| describe(tcx, hir_id, reporter));
        let (file, start) = locate(tcx, unit, attribute_span);
        found.push((
            Entry {
                file,
                start,
                lint,
                level: level.to_owned(),
                kind: node.kind.name().to_owned(),
                owner: node.owner.clone(),
                digest: node.digest.clone(),
                reason,
                inner: style == AttrStyle::Inner,
                from_expansion: attribute_span.from_expansion() || meta.span.from_expansion(),
                foreign_code: node.foreign_code.clone(),
            },
            attribute_span,
        ));
    }
}

/// The node an attribute covers, its owner path, the digest of the node and what in it is foreign.
fn describe<'tcx>(tcx: TyCtxt<'tcx>, hir_id: HirId, reporter: &mut Reporter<'tcx>) -> Described {
    let node = cover(tcx, hir_id);
    let owner = owner_path(tcx, hir_id);
    let Some(walk) = &node.walk else {
        return Described {
            kind: node.kind,
            owner,
            digest: String::new(),
            foreign_code: Vec::new(),
        };
    };
    let audit = node_audit::audit(tcx, walk);
    let mut foreign_code: Vec<String> = audit.foreign_code.iter().cloned().collect();
    if node.span.from_expansion() {
        foreign_code.push("the covered node itself comes from a macro expansion".to_owned());
    }
    let text = tcx
        .sess
        .source_map()
        .span_to_snippet(node.span.source_callsite())
        .unwrap_or_else(|error| {
            reporter.fatal(format!(
                "keylint: cannot read the source text of a suppressed node: {error:?}"
            ));
            String::new()
        });
    Described {
        kind: node.kind,
        owner,
        digest: node_audit::digest(&text, &audit),
        foreign_code,
    }
}

/// The definition path of the nearest HIR owner, relative to the crate, with impl disambiguators.
fn owner_path(tcx: TyCtxt<'_>, hir_id: HirId) -> String {
    let path = tcx.def_path(hir_id.owner.def_id.to_def_id());
    let segments: Vec<String> = path
        .data
        .iter()
        .map(|segment| segment.as_sym(true).as_str().to_owned())
        .collect();
    if segments.is_empty() {
        "{crate}".to_owned()
    } else {
        segments.join("::")
    }
}

/// An exhaustive classification of the node an attribute is attached to.
fn cover(tcx: TyCtxt<'_>, hir_id: HirId) -> Covered<'_> {
    let node = tcx.hir_node(hir_id);
    match node {
        Node::Item(item) => match item.kind {
            ItemKind::Fn { .. } => Covered {
                kind: NodeKind::FnItem,
                span: item.span,
                walk: Some(Audited::Item(item)),
            },
            ItemKind::Mod(..) => Covered::other(NodeKind::Module, item.span),
            ItemKind::Impl(_) => Covered::other(NodeKind::Impl, item.span),
            ItemKind::ExternCrate(..)
            | ItemKind::Use(..)
            | ItemKind::Static(..)
            | ItemKind::Const(..)
            | ItemKind::Macro(..)
            | ItemKind::ForeignMod { .. }
            | ItemKind::GlobalAsm { .. }
            | ItemKind::TyAlias(..)
            | ItemKind::Enum(..)
            | ItemKind::Struct(..)
            | ItemKind::Union(..)
            | ItemKind::Trait { .. }
            | ItemKind::TraitAlias(..)
            | ItemKind::TestBinderConstraints { .. } => {
                Covered::other(NodeKind::OtherItem, item.span)
            }
        },
        Node::ImplItem(item) => match item.kind {
            ImplItemKind::Fn(..) => Covered {
                kind: NodeKind::ImplFn,
                span: item.span,
                walk: Some(Audited::ImplItem(item)),
            },
            ImplItemKind::Const(..) | ImplItemKind::Type(..) => {
                Covered::other(NodeKind::OtherAssociatedItem, item.span)
            }
        },
        Node::TraitItem(item) => match item.kind {
            TraitItemKind::Fn(_, TraitFn::Provided(_)) => Covered {
                kind: NodeKind::TraitFnWithBody,
                span: item.span,
                walk: Some(Audited::TraitItem(item)),
            },
            TraitItemKind::Fn(_, TraitFn::Required(_)) => {
                Covered::other(NodeKind::TraitFnWithoutBody, item.span)
            }
            TraitItemKind::Const(..) | TraitItemKind::Type(..) => {
                Covered::other(NodeKind::OtherAssociatedItem, item.span)
            }
        },
        Node::ForeignItem(item) => Covered::other(NodeKind::ForeignItem, item.span),
        Node::Crate(module) => Covered::other(NodeKind::CrateRoot, module.spans.inner_span),
        Node::LetStmt(local) => statement(tcx, local.hir_id, NodeKind::LetStatement, local.span),
        Node::Expr(expression) => statement(
            tcx,
            expression.hir_id,
            NodeKind::ExpressionStatement,
            expression.span,
        ),
        Node::Stmt(stmt) => Covered::other(NodeKind::OtherStatement, stmt.span),
        Node::Block(block) => Covered::other(NodeKind::Block, block.span),
        Node::Arm(arm) => Covered::other(NodeKind::Arm, arm.span),
        Node::Pat(pattern) => Covered::other(NodeKind::Pattern, pattern.span),
        Node::PatField(field) => Covered::other(NodeKind::Pattern, field.span),
        Node::PatExpr(expression) => Covered::other(NodeKind::Pattern, expression.span),
        Node::TyPat(pattern) => Covered::other(NodeKind::Pattern, pattern.span),
        Node::Param(param) => Covered::other(NodeKind::Declaration, param.span),
        Node::Variant(variant) => Covered::other(NodeKind::Declaration, variant.span),
        Node::Field(field) => Covered::other(NodeKind::Declaration, field.span),
        Node::GenericParam(param) => Covered::other(NodeKind::Declaration, param.span),
        Node::NestedUseTree(_)
        | Node::AnonConst(_)
        | Node::ConstBlock(_)
        | Node::ConstArg(_)
        | Node::ExprField(_)
        | Node::ConstArgExprField(_)
        | Node::PathSegment(_)
        | Node::Ty(_)
        | Node::AssocItemConstraint(_)
        | Node::TraitRef(_)
        | Node::OpaqueTy(_)
        | Node::Ctor(_)
        | Node::Lifetime(_)
        | Node::Infer(_)
        | Node::WherePredicate(_)
        | Node::PreciseCapturingNonLifetimeArg(_)
        | Node::TestBinderForall(_)
        | Node::TestBinderExists(_)
        | Node::TestBinderBoundTypeConstraint(_)
        | Node::Synthetic
        | Node::Err(_) => Covered::other(NodeKind::OtherNode, tcx.hir_span(hir_id)),
    }
}

/// A `let` or an expression is a statement when its parent is the statement that holds it; the text of
/// the node is then the whole statement, semicolon included.
fn statement(tcx: TyCtxt<'_>, child: HirId, kind: NodeKind, own_span: Span) -> Covered<'_> {
    let Node::Stmt(stmt) = tcx.parent_hir_node(child) else {
        return Covered::other(non_statement(kind), own_span);
    };
    let holds_child = match stmt.kind {
        StmtKind::Let(local) => local.hir_id == child,
        StmtKind::Expr(expression) | StmtKind::Semi(expression) => expression.hir_id == child,
        StmtKind::Item(_) => false,
    };
    if holds_child {
        Covered {
            kind,
            span: stmt.span,
            walk: Some(Audited::Stmt(stmt, stmt.hir_id)),
        }
    } else {
        Covered::other(non_statement(kind), own_span)
    }
}

/// The kind of a `let` or expression that is not a statement of its own.
fn non_statement(kind: NodeKind) -> NodeKind {
    match kind {
        NodeKind::LetStatement => NodeKind::OtherNode,
        _ => NodeKind::Expression,
    }
}

/// The file of `span` relative to the package folder (with `/`) and the byte offset of its start; the
/// call site of an expansion, since a span from a macro has no place of its own.
fn locate(tcx: TyCtxt<'_>, unit: &Unit, span: Span) -> (String, u32) {
    let span = span.source_callsite();
    let position = tcx.sess.source_map().lookup_char_pos(span.lo());
    let start = span.lo().0 - position.file.start_pos.0;
    let file = match &position.file.name {
        FileName::Real(real) => real.local_path().and_then(|path| {
            let path: PathBuf = location::normalize(path, &unit.base);
            let folder = location::normalize(&unit.manifest_directory, &unit.base);
            path.strip_prefix(folder)
                .ok()
                .map(|relative| relative.to_string_lossy().replace('\\', "/"))
        }),
        _ => None,
    };
    (
        file.unwrap_or_else(|| "(outside the package folder)".to_owned()),
        start,
    )
}
