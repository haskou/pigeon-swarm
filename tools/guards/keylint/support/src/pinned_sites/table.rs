// SPDX-License-Identifier: AGPL-3.0-only
//! The rows, the gated entries and the reader of the pinned-site table (see the parent module
//! for the file format). Standard library only.

use std::fmt;

use super::{GuardedLint, NodeKind};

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
