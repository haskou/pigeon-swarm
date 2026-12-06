// SPDX-License-Identifier: AGPL-3.0-only
//! The two guarded lints and the node kinds a row may pin (part of the pinned-site table, see
//! the parent module for the file format). Standard library only.

/// The lints whose suppression the table pins: the two clippy lists of `clippy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuardedLint {
    /// `clippy::disallowed_methods`.
    Methods,
    /// `clippy::disallowed_types`.
    Types,
}

impl GuardedLint {
    /// Both lints.
    pub const ALL: [Self; 2] = [Self::Methods, Self::Types];

    /// The lint name without the `clippy::` prefix.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Methods => "disallowed_methods",
            Self::Types => "disallowed_types",
        }
    }

    /// The lint with this name, if it is guarded.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|lint| lint.name() == name)
    }
}

/// What a suppression attribute is attached to, as the compiler's HIR sees it. The driver decides the
/// kind with an exhaustive `match` over `rustc_hir::Node`; the kinds that no row may use are buckets
/// (they are refused, never admitted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    /// A `let` statement.
    LetStatement,
    /// An expression statement (`expr;` or a block-like expression), not an expression in another place.
    ExpressionStatement,
    /// A free `fn` item.
    FnItem,
    /// A `fn` of an `impl` block.
    ImplFn,
    /// A `fn` of a trait with a default body.
    TraitFnWithBody,
    /// A trait `fn` without a body.
    TraitFnWithoutBody,
    /// The crate root (`#![...]` at the top of the crate).
    CrateRoot,
    /// A `mod` item (its inner attributes included).
    Module,
    /// An `impl` block.
    Impl,
    /// Any other item (`struct`, `enum`, `trait`, `const`, `static`, `use`, ...).
    OtherItem,
    /// An associated item of an `impl` or a trait that is not a `fn` (`const`, `type`).
    OtherAssociatedItem,
    /// An item of an `extern` block.
    ForeignItem,
    /// An expression that is not a statement (an argument, an operand, a tail expression, ...).
    Expression,
    /// A statement that is neither a `let` nor an expression statement.
    OtherStatement,
    /// A block.
    Block,
    /// A match arm.
    Arm,
    /// A pattern or a part of one.
    Pattern,
    /// A struct field, enum variant or function parameter.
    Declaration,
    /// Anything else the HIR can attach an attribute to.
    OtherNode,
}

impl NodeKind {
    /// Every kind, for the exhaustive tests.
    pub const ALL: [Self; 19] = [
        Self::LetStatement,
        Self::ExpressionStatement,
        Self::FnItem,
        Self::ImplFn,
        Self::TraitFnWithBody,
        Self::TraitFnWithoutBody,
        Self::CrateRoot,
        Self::Module,
        Self::Impl,
        Self::OtherItem,
        Self::OtherAssociatedItem,
        Self::ForeignItem,
        Self::Expression,
        Self::OtherStatement,
        Self::Block,
        Self::Arm,
        Self::Pattern,
        Self::Declaration,
        Self::OtherNode,
    ];

    /// The name used in the table and in the unit reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LetStatement => "let_statement",
            Self::ExpressionStatement => "expression_statement",
            Self::FnItem => "fn_item",
            Self::ImplFn => "impl_fn",
            Self::TraitFnWithBody => "trait_fn_with_body",
            Self::TraitFnWithoutBody => "trait_fn_without_body",
            Self::CrateRoot => "crate_root",
            Self::Module => "module",
            Self::Impl => "impl",
            Self::OtherItem => "other_item",
            Self::OtherAssociatedItem => "other_associated_item",
            Self::ForeignItem => "foreign_item",
            Self::Expression => "expression",
            Self::OtherStatement => "other_statement",
            Self::Block => "block",
            Self::Arm => "arm",
            Self::Pattern => "pattern",
            Self::Declaration => "declaration",
            Self::OtherNode => "other_node",
        }
    }

    /// The kind with this name; `None` for a name this version does not know (a fail-closed case).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// R3: the nodes a row may pin. `disallowed_methods` only on a `let` or an expression statement
    /// (the statement bounds the banned call); `disallowed_types` also on a `fn` with a body, because
    /// a type is named in the signature and the body of the one function that builds it.
    #[must_use]
    pub const fn admits(self, lint: GuardedLint) -> bool {
        match self {
            Self::LetStatement | Self::ExpressionStatement => true,
            Self::FnItem | Self::ImplFn | Self::TraitFnWithBody => {
                matches!(lint, GuardedLint::Types)
            }
            Self::TraitFnWithoutBody
            | Self::CrateRoot
            | Self::Module
            | Self::Impl
            | Self::OtherItem
            | Self::OtherAssociatedItem
            | Self::ForeignItem
            | Self::Expression
            | Self::OtherStatement
            | Self::Block
            | Self::Arm
            | Self::Pattern
            | Self::Declaration
            | Self::OtherNode => false,
        }
    }
}
