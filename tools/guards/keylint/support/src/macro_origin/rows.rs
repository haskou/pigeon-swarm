// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed rows of `expanded-macro-crates.toml` (PS-855, holder H-MO): every macro that expands
//! in member code is defined by a crate that has a row here, keyed by name, exact version, registry
//! source and the checksum of the lock. The file is compiled into the driver and the helper, so the
//! two cannot disagree.
//!
//! Strict parse: an unknown key, an unknown class, a checksum that is not 64 lowercase hex digits, an
//! empty reason or evidence, a duplicate row and a row for a joiner or a discriminator are errors.

use serde::Deserialize;
use std::collections::BTreeSet;
use thiserror::Error;

/// The reviewed rows, compiled in.
pub const ROWS_TEXT: &str = include_str!("../../../expanded-macro-crates.toml");

/// Packages that never get a row. `paste` and `pastey` join identifiers from pieces, so they can spell a
/// `cfg` predicate that no text names; `rustversion` is a toolchain discriminator (the keylint nightly
/// and the product stable compiler expand it differently). SL-HOLD855 rulings E1 and E3: a member that
/// expands one of them is refused, a row for one is malformed.
pub const NEVER_ROWS: [&str; 3] = ["paste", "pastey", "rustversion"];

/// What a reviewed crate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// A procedural-macro crate whose macros expand in member code.
    ProcMacro,
    /// A library whose `macro_rules!` macros expand in member code.
    Declarative,
    /// A crate that is in the lock closure of a reviewed procedural-macro crate and loads at expansion
    /// time (the syntax libraries, support crates, the logic a thin macro shell delegates to).
    ExpansionClosure,
}

impl Class {
    /// The spelling of the file.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Class::ProcMacro => "proc-macro",
            Class::Declarative => "declarative",
            Class::ExpansionClosure => "expansion-closure",
        }
    }
}

/// One reviewed crate.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// Package name in `Cargo.lock`.
    pub package: String,
    /// Exact locked version.
    pub version: String,
    /// The `source` of the lock entry (`registry+...` or `sparse+...`).
    pub source: String,
    /// The `checksum` of the lock entry, 64 lowercase hex digits.
    pub checksum: String,
    /// What the crate is for.
    pub class: Class,
    /// What the review found for the pinned bytes.
    pub reason: String,
    /// The risky-pattern hits that were read, and what each is.
    pub evidence: String,
}

impl Row {
    /// `name version`, for messages.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{} {}", self.package, self.version)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "crate")]
    crates: Vec<Row>,
}

/// Why the rows could not be read.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RowsError {
    /// The text is not the expected TOML.
    #[error("expanded-macro-crates.toml: {0}")]
    Toml(String),
    /// A row is malformed.
    #[error("expanded-macro-crates.toml: row `{row}`: {message}")]
    Row {
        /// `name version` of the row.
        row: String,
        /// What is wrong.
        message: String,
    },
    /// The file has no row, or two rows for one package and version.
    #[error("expanded-macro-crates.toml: {0}")]
    File(String),
}

/// The reviewed rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rows(pub Vec<Row>);

impl Rows {
    /// Parses `text` strictly.
    ///
    /// # Errors
    /// Any malformed row or file, see the module documentation.
    pub fn parse(text: &str) -> Result<Self, RowsError> {
        let file: File =
            toml::from_str(text).map_err(|error| RowsError::Toml(error.to_string()))?;
        if file.crates.is_empty() {
            return Err(RowsError::File("no row".to_owned()));
        }
        let mut seen = BTreeSet::new();
        for row in &file.crates {
            check_row(row)?;
            if !seen.insert((row.package.clone(), row.version.clone())) {
                return Err(RowsError::File(format!(
                    "`{}` is listed twice",
                    row.label()
                )));
            }
        }
        Ok(Self(file.crates))
    }

    /// The compiled-in rows.
    ///
    /// # Errors
    /// The shipped file is malformed (a test keeps it well-formed).
    pub fn shipped() -> Result<Self, RowsError> {
        Self::parse(ROWS_TEXT)
    }
}

fn check_row(row: &Row) -> Result<(), RowsError> {
    let bad = |message: &str| RowsError::Row {
        row: row.label(),
        message: message.to_owned(),
    };
    if row.package.is_empty() || row.version.is_empty() {
        return Err(bad("package and version must not be empty"));
    }
    if NEVER_ROWS.contains(&row.package.as_str()) {
        return Err(bad(
            "joiners and toolchain discriminators never get a row (SL-HOLD855 E1, E3)",
        ));
    }
    if !(row.source.starts_with("registry+") || row.source.starts_with("sparse+")) {
        return Err(bad("source must be a registry source of the lock"));
    }
    if !is_digest(&row.checksum) {
        return Err(bad("checksum must be 64 lowercase hex digits"));
    }
    if row.reason.trim().is_empty() || row.evidence.trim().is_empty() {
        return Err(bad("reason and evidence must not be empty"));
    }
    Ok(())
}

/// True for 64 lowercase hex digits.
#[must_use]
pub fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
