// SPDX-License-Identifier: AGPL-3.0-only
//! Reader of the shared ban list `tools/guards/clippy-bans.toml`.
//!
//! The file is TOML written in one fixed shape, so a line reader is enough;
//! anything outside the shape is an error, never skipped (guards fail loudly
//! on input they cannot judge). Accepted: blank lines, `#` comment lines, and
//! the tables `[[ban]]` and `[[unreachable]]` with `key = "string"` lines (and
//! `pinned = true`). Any other table is refused, including a
//! `[[generated]]` table.
//!
//! What a `[[ban]]` may hold is in the header of the file itself; the checks
//! that need `Cargo.lock` live in [`super`].

use std::collections::BTreeSet;

/// Which clippy list an entry goes into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lint {
    /// `disallowed-methods`.
    Methods,
    /// `disallowed-types`.
    Types,
}

/// What the path of a ban names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A free function or a tuple-struct constructor.
    Function,
    /// An inherent associated item.
    Method,
    /// An item of a trait: the entry bans it for every implementor.
    TraitMethod,
    /// A struct, enum or union.
    Type,
    /// A trait, in bounds, `impl Trait` and `dyn`.
    Trait,
}

impl Kind {
    /// The clippy list the entry belongs to.
    #[must_use]
    pub fn lint(self) -> Lint {
        match self {
            Kind::Function | Kind::Method | Kind::TraitMethod => Lint::Methods,
            Kind::Type | Kind::Trait => Lint::Types,
        }
    }
}

/// One `[[ban]]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    /// The clippy path.
    pub path: String,
    /// What the path names.
    pub kind: Kind,
    /// The Cargo package (or `std`, `core`, `alloc`) the path lives in.
    pub package: String,
    /// A dotted version prefix the path exists in; any version when `None`.
    pub version: Option<String>,
    /// What clippy prints.
    pub reason: String,
    /// The ADR, review or spike that fixes the entry.
    pub source: String,
    /// The entry belongs to a set read from one package version, so the
    /// package needs a row in the reviewed pin table.
    pub pinned: bool,
    /// The one workspace member whose `clippy.toml` does not carry the entry:
    /// the crate that holds the item by design (ADR 0013 section 3.6).
    pub exempt: Option<String>,
    /// 1-based line of the `[[ban]]` header.
    pub line: usize,
}

/// One (member, unit, path) for which clippy may warn that the path does not
/// refer to a reachable item: a `[[unreachable]]` table gives one per unit of
/// its `units` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedUnreachable {
    /// The workspace member.
    pub member: String,
    /// The compilation unit, `kind:name` as in the cargo JSON (`lib:pigeon_net`).
    pub unit: String,
    /// The clippy path.
    pub path: String,
    /// Why the unit lacks the item.
    pub reason: String,
    /// 1-based line of the header.
    pub line: usize,
}

/// The whole list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BanList {
    /// The `[[ban]]` tables, in file order.
    pub bans: Vec<Ban>,
    /// The `[[unreachable]]` tables, in file order.
    pub unreachable: Vec<ExpectedUnreachable>,
}

/// A line of the list the reader does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub reason: String,
}

pub(super) fn error(line: usize, reason: impl Into<String>) -> FormatError {
    FormatError {
        line,
        reason: reason.into(),
    }
}

/// Packages of the standard library; always in a closure.
pub const STANDARD_PACKAGES: &[&str] = &["std", "core", "alloc"];

/// A table being read.
enum Table {
    None,
    Ban(Fields),
    Unreachable(Fields),
}

/// The `key = value` lines of one table, with the line of the header.
#[derive(Default)]
struct Fields {
    line: usize,
    values: Vec<(String, Value)>,
}

#[derive(Clone)]
enum Value {
    Text(String),
    Flag(bool),
}

impl Fields {
    fn text(&self, key: &str) -> Option<&str> {
        self.values.iter().find_map(|(name, value)| match value {
            Value::Text(text) if name == key => Some(text.as_str()),
            _ => None,
        })
    }

    fn flag(&self, key: &str) -> Option<bool> {
        self.values.iter().find_map(|(name, value)| match value {
            Value::Flag(flag) if name == key => Some(*flag),
            _ => None,
        })
    }

    fn required(&self, key: &str) -> Result<String, FormatError> {
        match self.text(key) {
            Some(text) if !text.trim().is_empty() => Ok(text.to_owned()),
            _ => Err(error(self.line, format!("missing or empty `{key}`"))),
        }
    }
}

const BAN_KEYS: &[&str] = &[
    "path", "kind", "package", "version", "reason", "source", "pinned", "exempt",
];
const UNREACHABLE_KEYS: &[&str] = &["member", "units", "path", "reason"];

/// Every table of `text`, in file order.
///
/// # Errors
/// On any line outside the accepted shape, an unknown table or key, a key
/// given twice, a missing key, a path that is not `crate::item[::item…]`, a
/// path whose first segment is not the package, an unknown kind, or a path
/// listed twice.
pub fn parse(text: &str) -> Result<BanList, FormatError> {
    let mut list = BanList::default();
    let mut table = Table::None;
    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        let content = raw_line.trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if content.starts_with('[') {
            finish(std::mem::replace(&mut table, Table::None), &mut list)?;
            table = header(content, line)?;
            continue;
        }
        let (key, value) = key_value(content, line)?;
        let (fields, known) = match &mut table {
            Table::Ban(fields) => (fields, BAN_KEYS),
            Table::Unreachable(fields) => (fields, UNREACHABLE_KEYS),
            Table::None => return Err(error(line, format!("`{key}` is outside any table"))),
        };
        if fields.values.iter().any(|(name, _)| *name == key) {
            return Err(error(line, format!("key `{key}` given twice")));
        }
        if !known.contains(&key) {
            return Err(error(
                line,
                format!("unknown key `{key}` (known: {})", known.join(", ")),
            ));
        }
        fields.values.push((key.to_owned(), value));
    }
    finish(table, &mut list)?;
    check_unique_paths(&list)?;
    Ok(list)
}

fn header(content: &str, line: usize) -> Result<Table, FormatError> {
    let fields = Fields {
        line,
        values: Vec::new(),
    };
    match content {
        "[[ban]]" => Ok(Table::Ban(fields)),
        "[[unreachable]]" => Ok(Table::Unreachable(fields)),
        other => Err(error(
            line,
            format!("unknown table `{other}` (known: [[ban]], [[unreachable]])"),
        )),
    }
}

fn key_value(content: &str, line: usize) -> Result<(&str, Value), FormatError> {
    let (key, value) = content
        .split_once('=')
        .ok_or_else(|| error(line, format!("expected `key = value`, found `{content}`")))?;
    let key = key.trim();
    if key.is_empty() || !key.chars().all(|k| k.is_ascii_lowercase() || k == '-') {
        return Err(error(line, format!("bad key `{key}`")));
    }
    let value = value.trim();
    let parsed = match value {
        "true" => Value::Flag(true),
        "false" => Value::Flag(false),
        _ => Value::Text(plain_string(value, line)?),
    };
    Ok((key, parsed))
}

/// A basic TOML string with no escapes: a double quote or a backslash inside
/// is refused, so what the reader returns is exactly what clippy prints.
pub(super) fn plain_string(value: &str, line: usize) -> Result<String, FormatError> {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|body| !body.contains(['"', '\\']))
        .map(str::to_owned)
        .ok_or_else(|| {
            error(
                line,
                format!("expected a plain string (no quote, no backslash), found `{value}`"),
            )
        })
}

fn finish(table: Table, list: &mut BanList) -> Result<(), FormatError> {
    match table {
        Table::None => Ok(()),
        Table::Ban(fields) => {
            list.bans.push(ban(&fields)?);
            Ok(())
        }
        Table::Unreachable(fields) => {
            let member = fields.required("member")?;
            let path = fields.required("path")?;
            let reason = fields.required("reason")?;
            for unit in units(&fields)? {
                list.unreachable.push(ExpectedUnreachable {
                    member: member.clone(),
                    unit,
                    path: path.clone(),
                    reason: reason.clone(),
                    line: fields.line,
                });
            }
            Ok(())
        }
    }
}

/// The space-separated `units` of an `[[unreachable]]` table: no empty unit
/// (leading, trailing or double space) and none twice.
fn units(fields: &Fields) -> Result<Vec<String>, FormatError> {
    let mut units = Vec::new();
    for unit in fields.required("units")?.split(' ') {
        if unit.is_empty() || units.iter().any(|seen| seen == unit) {
            return Err(error(
                fields.line,
                format!("`units` has an empty or repeated unit: `{unit}`"),
            ));
        }
        units.push(unit.to_owned());
    }
    Ok(units)
}

fn ban(fields: &Fields) -> Result<Ban, FormatError> {
    let line = fields.line;
    let path = fields.required("path")?;
    let package = fields.required("package")?;
    let kind = kind(&fields.required("kind")?, line)?;
    let version = fields.text("version").map(str::to_owned);
    if let Some(version) = &version
        && !is_version_prefix(version)
    {
        return Err(error(
            line,
            format!(
                "`version = \"{version}\"` is not a dotted version prefix such as `3` or `0.2`"
            ),
        ));
    }
    if fields.flag("pinned") == Some(false) {
        return Err(error(line, "`pinned = false`: leave the key out"));
    }
    check_path(&path, &package, line)?;
    Ok(Ban {
        path,
        kind,
        package,
        version,
        reason: fields.required("reason")?,
        source: fields.required("source")?,
        pinned: fields.flag("pinned") == Some(true),
        exempt: fields.text("exempt").map(str::to_owned),
        line,
    })
}

fn kind(text: &str, line: usize) -> Result<Kind, FormatError> {
    match text {
        "function" => Ok(Kind::Function),
        "method" => Ok(Kind::Method),
        "trait-method" => Ok(Kind::TraitMethod),
        "type" => Ok(Kind::Type),
        "trait" => Ok(Kind::Trait),
        "alias" | "type-alias" | "re-export" => Err(error(
            line,
            format!(
                "kind `{text}`: clippy does not resolve a type alias (`hkdf::Hkdf::new` warns and forbids nothing); name the defining item (`hkdf::GenericHkdf::new`)"
            ),
        )),
        other => Err(error(
            line,
            format!("unknown kind `{other}` (known: function, method, trait-method, type, trait)"),
        )),
    }
}

fn is_version_prefix(text: &str) -> bool {
    !text.is_empty()
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|digit| digit.is_ascii_digit()))
}

/// Cargo treats `-` and `_` in a crate name as the same.
pub(super) fn normalized(name: &str) -> String {
    name.replace('-', "_")
}

fn check_path(path: &str, package: &str, line: usize) -> Result<(), FormatError> {
    let segments: Vec<&str> = path.split("::").collect();
    let well_formed = segments.len() >= 2
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|k| k.is_ascii_alphanumeric() || k == '_')
        });
    if !well_formed {
        return Err(error(
            line,
            format!("path `{path}` is not `crate::item[::item…]` with plain segments"),
        ));
    }
    if normalized(segments[0]) != normalized(package) {
        return Err(error(
            line,
            format!(
                "first segment `{}` of `{path}` is not the package `{package}`: a Cargo rename key is ignored by clippy without a warning and forbids nothing; start the path with the package name",
                segments[0]
            ),
        ));
    }
    Ok(())
}

fn check_unique_paths(list: &BanList) -> Result<(), FormatError> {
    let mut seen = BTreeSet::new();
    for ban in &list.bans {
        if !seen.insert(ban.path.as_str()) {
            return Err(error(
                ban.line,
                format!("path `{}` is listed twice", ban.path),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
