// SPDX-License-Identifier: AGPL-3.0-only
//! The table of reviewed lint-suppression sites (PS-833): the one source of truth for which
//! `#[expect(clippy::disallowed_methods)]` and `#[expect(clippy::disallowed_types)]` attributes the
//! workspace may carry, read by the keylint driver and its helper (through `KEYLINT_SUPPRESSION_ROWS`)
//! and by the `tools/guards` lint-suppression scan (through `include_str!`). The file is
//! `tools/guards/keylint/suppression-sites.txt`.
//!
//! This module uses only the standard library, because `tools/guards` includes this very file with
//! `#[path]`: one parser, one table, in both workspaces.
//!
//! # File format
//!
//! One directive per line; blank lines and lines starting with `#` are ignored.
//!
//! ```text
//! row <package> <file> <lint>
//! site <owner path> <node kind> <digest>
//! gated <package> <file> <lint> <owner path>
//! ```
//!
//! A `row` is a package, a source file (never a directory) and a guarded lint; the `site` lines that
//! follow it are its exact site list: where the attribute sits (the nearest HIR owner and the kind of
//! node it covers) and the SHA-256 of that node (see `suppressions::node_digest`). A `gated` line is
//! one of the entries of the key adapter's `#![cfg_attr(not(pigeon_keys_audit), allow(...))]`, which
//! the keys digest and the audit pass hold.

use std::fmt;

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

/// One pinned site of a row: where the attribute is and what it covers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    /// The nearest HIR owner of the attribute, as a definition path relative to the crate with impl
    /// disambiguators (`profile::own_observation::{impl}#2::observe_kept`), without spaces.
    pub owner: String,
    /// The kind of node the attribute covers.
    pub kind: NodeKind,
    /// Lower-case hex SHA-256 of the covered node (`suppressions::node_digest`).
    pub digest: String,
}

/// One row: a package, a file and a lint, with the exact list of sites in that file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Cargo package name.
    pub package: String,
    /// Source file relative to the package folder, with `/`.
    pub file: String,
    /// The lint the sites suppress.
    pub lint: GuardedLint,
    /// The exact sites, in file order.
    pub sites: Vec<Site>,
}

/// One entry of the key adapter's audit gate, accepted by the driver on the module `keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedEntry {
    /// Cargo package name.
    pub package: String,
    /// Source file relative to the package folder.
    pub file: String,
    /// The lint the gate allows.
    pub lint: GuardedLint,
    /// The owner of the gate: the module it is an inner attribute of.
    pub owner: String,
}

/// The whole table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    /// The pinned rows.
    pub rows: Vec<Row>,
    /// The gated entries of the key adapter.
    pub gated: Vec<GatedEntry>,
}

/// Why a table text was refused. Every case fails the lint: a table that is read wrongly pins nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableError {
    /// A line is not one of the three directives, or has the wrong number of fields.
    Syntax {
        /// 1-based line.
        line: usize,
        /// What is wrong.
        message: String,
    },
    /// A `site` line before any `row` line.
    SiteWithoutRow {
        /// 1-based line.
        line: usize,
    },
    /// The same package, file and lint in two rows.
    DuplicateRow {
        /// The row key as `package file lint`.
        key: String,
    },
    /// The same site twice in one row.
    DuplicateSite {
        /// The row key as `package file lint`.
        key: String,
    },
    /// A row without a site: it pins nothing and would let any site through unnoticed once filled.
    EmptyRow {
        /// The row key as `package file lint`.
        key: String,
    },
    /// A file that is not a plain relative `.rs` path (a directory row, a glob, `..`).
    NotAFileRow {
        /// The row key as `package file lint`.
        key: String,
    },
    /// A site whose node kind a row of this lint may not pin (R3).
    KindNotAdmitted {
        /// The row key as `package file lint`.
        key: String,
        /// The kind.
        kind: &'static str,
    },
    /// The same gated entry twice.
    DuplicateGated {
        /// The entry as `package file lint`.
        key: String,
    },
}

impl fmt::Display for TableError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, message } => write!(formatter, "line {line}: {message}"),
            Self::SiteWithoutRow { line } => {
                write!(
                    formatter,
                    "line {line}: a `site` line before any `row` line"
                )
            }
            Self::DuplicateRow { key } => write!(formatter, "row `{key}` is listed twice"),
            Self::DuplicateSite { key } => {
                write!(formatter, "row `{key}` lists the same site twice")
            }
            Self::EmptyRow { key } => write!(formatter, "row `{key}` has no site"),
            Self::NotAFileRow { key } => write!(
                formatter,
                "row `{key}` does not name one `.rs` file relative to the package (a directory row is refused)"
            ),
            Self::KindNotAdmitted { key, kind } => write!(
                formatter,
                "row `{key}` pins a `{kind}` node, which no row of that lint may pin"
            ),
            Self::DuplicateGated { key } => {
                write!(formatter, "gated entry `{key}` is listed twice")
            }
        }
    }
}

impl std::error::Error for TableError {}

/// True for a path that names one `.rs` file below the package folder.
#[must_use]
pub fn is_file_path(path: &str) -> bool {
    let plain_segment = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    };
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && !path.starts_with('/')
        && path.split('/').all(plain_segment)
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn syntax(line: usize, message: &str) -> TableError {
    TableError::Syntax {
        line,
        message: message.to_owned(),
    }
}

impl Table {
    /// Reads a table text.
    ///
    /// # Errors
    /// Any line that is not a directive of the format, a duplicate or empty row, a row for something
    /// other than one file, a node kind the row's lint may not pin, or a malformed digest.
    pub fn parse(text: &str) -> Result<Self, TableError> {
        let mut table = Self::default();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            match fields.as_slice() {
                ["row", package, file, lint_name] => {
                    table.add_row(line, package, file, lint_name)?;
                }
                ["site", owner, kind, digest] => table.add_site(line, owner, kind, digest)?,
                ["gated", package, file, lint_name, owner] => {
                    table.add_gated(line, package, file, lint_name, owner)?;
                }
                ["row" | "site" | "gated", ..] => {
                    return Err(syntax(line, "wrong number of fields for this directive"));
                }
                _ => return Err(syntax(line, "unknown directive")),
            }
        }
        table.check_rows()?;
        Ok(table)
    }

    fn add_row(
        &mut self,
        line: usize,
        package: &str,
        file: &str,
        lint_name: &str,
    ) -> Result<(), TableError> {
        let guarded = GuardedLint::parse(lint_name).ok_or_else(|| syntax(line, "unknown lint"))?;
        let key = format!("{package} {file} {}", guarded.name());
        if self
            .rows
            .iter()
            .any(|row| row.package == package && row.file == file && row.lint == guarded)
        {
            return Err(TableError::DuplicateRow { key });
        }
        self.rows.push(Row {
            package: package.to_owned(),
            file: file.to_owned(),
            lint: guarded,
            sites: Vec::new(),
        });
        Ok(())
    }

    fn add_site(
        &mut self,
        line: usize,
        owner: &str,
        kind: &str,
        digest: &str,
    ) -> Result<(), TableError> {
        let kind = NodeKind::parse(kind).ok_or_else(|| syntax(line, "unknown node kind"))?;
        if !is_digest(digest) {
            return Err(syntax(
                line,
                "the digest must be 64 lower-case hexadecimal digits",
            ));
        }
        let row = self
            .rows
            .last_mut()
            .ok_or(TableError::SiteWithoutRow { line })?;
        let site = Site {
            owner: owner.to_owned(),
            kind,
            digest: digest.to_owned(),
        };
        if row.sites.contains(&site) {
            return Err(TableError::DuplicateSite {
                key: row.key_text(),
            });
        }
        row.sites.push(site);
        Ok(())
    }

    fn add_gated(
        &mut self,
        line: usize,
        package: &str,
        file: &str,
        lint_name: &str,
        owner: &str,
    ) -> Result<(), TableError> {
        let guarded = GuardedLint::parse(lint_name).ok_or_else(|| syntax(line, "unknown lint"))?;
        let entry = GatedEntry {
            package: package.to_owned(),
            file: file.to_owned(),
            lint: guarded,
            owner: owner.to_owned(),
        };
        if !is_file_path(file) {
            return Err(TableError::NotAFileRow {
                key: format!("{package} {file} {}", guarded.name()),
            });
        }
        if self.gated.contains(&entry) {
            return Err(TableError::DuplicateGated {
                key: format!("{package} {file} {}", guarded.name()),
            });
        }
        self.gated.push(entry);
        Ok(())
    }

    /// The rules of the rows themselves (R1, R3): one file per row, at least one site, and only nodes
    /// the lint admits.
    fn check_rows(&self) -> Result<(), TableError> {
        for row in &self.rows {
            let key = row.key_text();
            if !is_file_path(&row.file) {
                return Err(TableError::NotAFileRow { key });
            }
            if row.sites.is_empty() {
                return Err(TableError::EmptyRow { key });
            }
            if let Some(site) = row.sites.iter().find(|site| !site.kind.admits(row.lint)) {
                return Err(TableError::KindNotAdmitted {
                    key,
                    kind: site.kind.name(),
                });
            }
        }
        Ok(())
    }

    /// The row of this package, file and lint.
    #[must_use]
    pub fn row(&self, package: &str, file: &str, lint: GuardedLint) -> Option<&Row> {
        self.rows
            .iter()
            .find(|row| row.package == package && row.file == file && row.lint == lint)
    }

    /// The gated entry of this package, file and lint.
    #[must_use]
    pub fn gated_entry(&self, package: &str, file: &str, lint: GuardedLint) -> Option<&GatedEntry> {
        self.gated
            .iter()
            .find(|entry| entry.package == package && entry.file == file && entry.lint == lint)
    }

    /// The files of this package that have a row, sorted, without repeats.
    #[must_use]
    pub fn files_of(&self, package: &str) -> Vec<&str> {
        let mut files: Vec<&str> = self
            .rows
            .iter()
            .filter(|row| row.package == package)
            .map(|row| row.file.as_str())
            .collect();
        files.sort_unstable();
        files.dedup();
        files
    }

    /// Whether `lint` may be suppressed in `file` of `package`: a row names the file, or, when
    /// `gated` (the attribute is a direct argument of `cfg_attr(not(pigeon_keys_audit), ...)`), a
    /// gated entry does. This is the question the source scan of `tools/guards` asks.
    #[must_use]
    pub fn allows(&self, package: &str, file: &str, lint: GuardedLint, gated: bool) -> bool {
        self.row(package, file, lint).is_some()
            || (gated && self.gated_entry(package, file, lint).is_some())
    }
}

impl Row {
    /// The row as `package file lint`, for messages.
    #[must_use]
    pub fn key_text(&self) -> String {
        format!("{} {} {}", self.package, self.file, self.lint.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn one_row(extra: &str) -> String {
        format!(
            "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement {DIGEST}\n{extra}"
        )
    }

    #[test]
    fn a_well_formed_table_is_read() {
        let text = format!(
            "# comment\n\n{}row pigeon-crypto src/kdf/derivation.rs disallowed_types\nsite kdf::derivation::argon2id fn_item {DIGEST}\ngated pigeon-crypto src/keys/mod.rs disallowed_types keys\n",
            one_row("")
        );
        let table = Table::parse(&text).expect("table");
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.gated.len(), 1);
        assert!(table.allows("pigeon-sdk", "src/a.rs", GuardedLint::Methods, false));
        assert!(!table.allows("pigeon-sdk", "src/a.rs", GuardedLint::Types, false));
        assert!(!table.allows("pigeon-sdk", "src/b.rs", GuardedLint::Methods, false));
        assert!(table.allows("pigeon-crypto", "src/keys/mod.rs", GuardedLint::Types, true));
        assert!(!table.allows(
            "pigeon-crypto",
            "src/keys/mod.rs",
            GuardedLint::Types,
            false
        ));
        assert_eq!(table.files_of("pigeon-sdk"), vec!["src/a.rs"]);
    }

    #[test]
    fn every_node_kind_has_a_unique_name_that_reads_back() {
        for kind in NodeKind::ALL {
            assert_eq!(NodeKind::parse(kind.name()), Some(kind));
        }
        let mut names: Vec<&str> = NodeKind::ALL.iter().map(|kind| kind.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), NodeKind::ALL.len());
        assert_eq!(NodeKind::parse("fn"), None);
    }

    #[test]
    fn only_statements_carry_the_methods_lint_and_functions_with_bodies_carry_the_types_lint() {
        let methods: Vec<NodeKind> = NodeKind::ALL
            .into_iter()
            .filter(|kind| kind.admits(GuardedLint::Methods))
            .collect();
        assert_eq!(
            methods,
            vec![NodeKind::LetStatement, NodeKind::ExpressionStatement]
        );
        let types: Vec<NodeKind> = NodeKind::ALL
            .into_iter()
            .filter(|kind| kind.admits(GuardedLint::Types))
            .collect();
        assert_eq!(
            types,
            vec![
                NodeKind::LetStatement,
                NodeKind::ExpressionStatement,
                NodeKind::FnItem,
                NodeKind::ImplFn,
                NodeKind::TraitFnWithBody
            ]
        );
    }

    #[test]
    fn a_table_that_is_read_wrongly_is_refused() {
        let cases: [(&str, String); 12] = [
            ("unknown directive", "rows a b c".to_owned()),
            ("wrong field count", "row pigeon-sdk src/a.rs".to_owned()),
            (
                "unknown lint",
                format!("row pigeon-sdk src/a.rs clippy::all\nsite f let_statement {DIGEST}"),
            ),
            ("site before row", format!("site f let_statement {DIGEST}")),
            (
                "unknown kind",
                "row pigeon-sdk src/a.rs disallowed_methods\nsite f statement 00".to_owned(),
            ),
            (
                "short digest",
                "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement abcd".to_owned(),
            ),
            (
                "upper-case digest",
                format!(
                    "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement {}",
                    DIGEST.to_uppercase()
                ),
            ),
            (
                "zero sites",
                "row pigeon-sdk src/a.rs disallowed_methods".to_owned(),
            ),
            (
                "directory row",
                format!("row pigeon-crypto src/kdf disallowed_types\nsite f fn_item {DIGEST}"),
            ),
            (
                "duplicate row",
                one_row(&format!(
                    "row pigeon-sdk src/a.rs disallowed_methods\nsite g let_statement {DIGEST}\n"
                )),
            ),
            (
                "duplicate site",
                one_row(&format!("site f let_statement {DIGEST}\n")),
            ),
            (
                "fn item for the methods lint",
                format!("row pigeon-sdk src/a.rs disallowed_methods\nsite f fn_item {DIGEST}"),
            ),
        ];
        for (name, text) in cases {
            assert!(Table::parse(&text).is_err(), "{name} must be refused");
        }
    }

    #[test]
    fn file_rows_are_plain_relative_rs_paths() {
        for good in ["src/a.rs", "tests/support/mod.rs", "src/a-b/c_d.rs"] {
            assert!(is_file_path(good), "{good}");
        }
        for bad in [
            "src",
            "src/kdf",
            "src/",
            "/src/a.rs",
            "../a.rs",
            "src/../a.rs",
            "src/*.rs",
            "src//a.rs",
            "",
            "a.rs/",
            "src/a.rs ",
        ] {
            assert!(!is_file_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_gated_entry_names_one_file_and_is_not_listed_twice() {
        assert!(Table::parse("gated pigeon-crypto src/keys disallowed_types keys").is_err());
        assert!(
            Table::parse(
                "gated pigeon-crypto src/keys/mod.rs disallowed_types keys\ngated pigeon-crypto src/keys/mod.rs disallowed_types keys"
            )
            .is_err()
        );
    }
}
