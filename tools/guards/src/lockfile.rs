// SPDX-License-Identifier: AGPL-3.0-only
//! Reads the packages of a `Cargo.lock`.
//!
//! The lock is the resolved graph: unlike `cargo metadata --no-deps`, it
//! shows a crate that `[patch]` or `[replace]` (in `Cargo.toml` or in a
//! cargo config file) points at a local path, as a package without a
//! `source`. Cargo writes the file in a fixed format, so a line reader is
//! enough; anything outside that format is an error, never skipped.
//!
//! Accepted: blank lines, `#` comments, the top-level `version = N`, the
//! tables `[[package]]`, `[[patch.unused]]` and `[metadata]` (old format),
//! and inside a package the keys `name`, `version`, `source`, `checksum`,
//! `replace` and `dependencies` (a one-line or multi-line array of
//! strings).

/// One `[[package]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Where it comes from (`registry+…`, `git+…`); `None` for a local
    /// (path) package.
    pub source: Option<String>,
    /// Its `dependencies` entries as cargo writes them: `name`,
    /// `name version` or `name version (source)`, in file order (PS-237:
    /// the resolved graph the transitive-crypto rule walks).
    pub dependencies: Vec<String>,
    /// 1-based line of its `[[package]]` header.
    pub line: usize,
}

/// A line of `Cargo.lock` the reader does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockFormatError {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub reason: String,
}

/// The table the reader is in.
enum Table {
    Top,
    Package(PackageFields),
    UnusedPatch,
    Metadata,
}

#[derive(Default)]
struct PackageFields {
    line: usize,
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    dependencies: Vec<String>,
}

const PACKAGE_KEYS: &[&str] = &[
    "name",
    "version",
    "source",
    "checksum",
    "replace",
    "dependencies",
];

/// Every `[[package]]` of `text`, in file order.
///
/// # Errors
/// On any line outside the accepted format, a package without `name` or
/// `version`, a key given twice, or a package listed twice with the same
/// name, version and source.
pub fn packages(text: &str) -> Result<Vec<LockedPackage>, LockFormatError> {
    let mut out = Vec::new();
    let mut table = Table::Top;
    let mut seen_keys: Vec<String> = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, raw_line)) = lines.next() {
        let line = index + 1;
        let content = raw_line.trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if content.starts_with('[') {
            finish(std::mem::replace(&mut table, Table::Top), &mut out)?;
            table = table_header(content, line)?;
            seen_keys.clear();
            continue;
        }
        let (key, value) = key_value(content, line)?;
        if seen_keys.iter().any(|seen| seen == key) {
            return Err(error(line, format!("key `{key}` given twice")));
        }
        seen_keys.push(key.to_owned());
        match &mut table {
            Table::Top if key == "version" => integer(value, line)?,
            Table::Top => return Err(error(line, format!("unknown top-level key `{key}`"))),
            Table::Package(fields) => package_field(fields, key, value, line, &mut lines)?,
            Table::UnusedPatch | Table::Metadata => any_value(value, line, &mut lines)?,
        }
    }
    finish(table, &mut out)?;
    Ok(out)
}

fn error(line: usize, reason: String) -> LockFormatError {
    LockFormatError { line, reason }
}

fn table_header(content: &str, line: usize) -> Result<Table, LockFormatError> {
    match content {
        "[[package]]" => Ok(Table::Package(PackageFields {
            line,
            ..PackageFields::default()
        })),
        "[[patch.unused]]" => Ok(Table::UnusedPatch),
        "[metadata]" => Ok(Table::Metadata),
        other => Err(error(line, format!("unknown table `{other}`"))),
    }
}

/// Ends the current table; a finished package is checked and kept.
fn finish(table: Table, out: &mut Vec<LockedPackage>) -> Result<(), LockFormatError> {
    let Table::Package(fields) = table else {
        return Ok(());
    };
    let line = fields.line;
    let (Some(name), Some(version)) = (fields.name, fields.version) else {
        return Err(error(line, "package without `name` or `version`".into()));
    };
    let package = LockedPackage {
        name,
        version,
        source: fields.source,
        dependencies: fields.dependencies,
        line,
    };
    if let Some(earlier) = out.iter().find(|earlier| {
        (&earlier.name, &earlier.version, &earlier.source)
            == (&package.name, &package.version, &package.source)
    }) {
        return Err(error(
            line,
            format!(
                "package {} {} listed twice (first on line {})",
                package.name, package.version, earlier.line
            ),
        ));
    }
    out.push(package);
    Ok(())
}

fn key_value(content: &str, line: usize) -> Result<(&str, &str), LockFormatError> {
    let (key, value) = content
        .split_once('=')
        .ok_or_else(|| error(line, format!("expected `key = value`, found `{content}`")))?;
    let key = key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|k| k.is_ascii_alphanumeric() || k == '_' || k == '-')
    {
        return Err(error(line, format!("bad key `{key}`")));
    }
    Ok((key, value.trim()))
}

fn package_field<'a>(
    fields: &mut PackageFields,
    key: &str,
    value: &str,
    line: usize,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Result<(), LockFormatError> {
    if !PACKAGE_KEYS.contains(&key) {
        return Err(error(line, format!("unknown package key `{key}`")));
    }
    match key {
        "name" => fields.name = Some(string(value, line)?),
        "version" => fields.version = Some(string(value, line)?),
        "source" => fields.source = Some(string(value, line)?),
        "dependencies" => fields.dependencies = string_array(value, line, lines)?,
        _ => any_value(value, line, lines)?,
    }
    Ok(())
}

/// An array of strings, one-line or multi-line.
fn string_array<'a>(
    value: &str,
    line: usize,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Result<Vec<String>, LockFormatError> {
    if value == "[" {
        let mut items = Vec::new();
        for (index, raw_line) in lines.by_ref() {
            let item = raw_line.trim();
            if item == "]" {
                return Ok(items);
            }
            items.push(string(item.strip_suffix(',').unwrap_or(item), index + 1)?);
        }
        return Err(error(line, "array is never closed".into()));
    }
    let items = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| error(line, format!("expected an array, found `{value}`")))?;
    items
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| string(item, line))
        .collect()
}

/// A string or an array of strings; a multi-line array (`[` ending the
/// line) is read up to its closing `]`.
fn any_value<'a>(
    value: &str,
    line: usize,
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
) -> Result<(), LockFormatError> {
    if value == "[" {
        skip_multiline_array(lines, line)
    } else {
        string_or_array(value, line)
    }
}

/// A basic TOML string without escapes (cargo never writes any in a lock).
fn string(value: &str, line: usize) -> Result<String, LockFormatError> {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|body| !body.contains(['"', '\\']))
        .map(str::to_owned)
        .ok_or_else(|| error(line, format!("expected a plain string, found `{value}`")))
}

fn integer(value: &str, line: usize) -> Result<(), LockFormatError> {
    if !value.is_empty() && value.chars().all(|k| k.is_ascii_digit()) {
        Ok(())
    } else {
        Err(error(line, format!("expected an integer, found `{value}`")))
    }
}

/// A string, or a one-line array of strings (`[]`, `["a", "b"]`).
fn string_or_array(value: &str, line: usize) -> Result<(), LockFormatError> {
    let Some(items) = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return string(value, line).map(drop);
    };
    items
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .try_for_each(|item| string(item, line).map(drop))
}

/// The items of an array opened with `[` at the end of line `line`, up to
/// its closing `]` line.
fn skip_multiline_array<'a>(
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
    line: usize,
) -> Result<(), LockFormatError> {
    for (index, raw_line) in lines.by_ref() {
        let item = raw_line.trim();
        if item == "]" {
            return Ok(());
        }
        string(item.strip_suffix(',').unwrap_or(item), index + 1)?;
    }
    Err(error(line, "array is never closed".into()))
}

mod pins;

pub use pins::{PinRow, PinSource, REVIEWED_PINS, pin_violations};

#[cfg(test)]
mod tests {
    use super::{LockedPackage, packages};

    const REAL_SHAPE: &str = r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "pigeon-core"
version = "0.0.0"
dependencies = [
 "serde",
 "sha2 0.10.9",
]

[[package]]
name = "sha2"
version = "0.10.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[patch.unused]]
name = "unused"
version = "1.0.0"
"#;

    fn package(name: &str, version: &str, source: Option<&str>, line: usize) -> LockedPackage {
        LockedPackage {
            name: name.into(),
            version: version.into(),
            source: source.map(Into::into),
            dependencies: Vec::new(),
            line,
        }
    }

    fn reason(text: &str) -> String {
        packages(text).expect_err("must be rejected").reason
    }

    #[test]
    fn reads_packages_of_a_real_lock() {
        assert_eq!(
            packages(REAL_SHAPE).unwrap(),
            vec![
                LockedPackage {
                    dependencies: vec!["serde".into(), "sha2 0.10.9".into()],
                    ..package("pigeon-core", "0.0.0", None, 5)
                },
                package(
                    "sha2",
                    "0.10.9",
                    Some("registry+https://github.com/rust-lang/crates.io-index"),
                    13
                ),
            ]
        );
    }

    #[test]
    fn a_replaced_package_appears_twice_with_different_sources() {
        let text = "version = 4\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nreplace = \"serde 1.0.0\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n";
        let found = packages(text).unwrap();
        assert_eq!(found[1], package("serde", "1.0.0", None, 7));
    }

    #[test]
    fn dependencies_are_read_from_one_line_and_multi_line_arrays() {
        let text = "[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"b\", \"c 2.0.0\"]\n[[package]]\nname = \"d\"\nversion = \"1\"\ndependencies = []\n";
        let found = packages(text).unwrap();
        assert_eq!(found[0].dependencies, ["b", "c 2.0.0"]);
        assert_eq!(found[1].dependencies, Vec::<String>::new());
    }

    #[test]
    fn dependencies_that_are_not_an_array_are_an_error() {
        let text = "[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = \"b\"\n";
        assert!(reason(text).contains("expected an array"));
    }

    #[test]
    fn unknown_table_is_an_error() {
        assert!(reason("[[packages]]\n").contains("unknown table"));
    }

    #[test]
    fn unknown_package_key_is_an_error() {
        assert!(
            reason("[[package]]\nname = \"a\"\nversion = \"1\"\npath = \"x\"\n")
                .contains("unknown package key")
        );
    }

    #[test]
    fn unknown_top_level_key_is_an_error() {
        assert!(reason("format = 4\n").contains("unknown top-level key"));
    }

    #[test]
    fn package_without_version_is_an_error() {
        assert!(reason("[[package]]\nname = \"a\"\n").contains("without `name` or `version`"));
    }

    #[test]
    fn repeated_key_is_an_error() {
        assert!(
            reason("[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"1\"\n")
                .contains("given twice")
        );
    }

    #[test]
    fn duplicate_package_is_an_error() {
        let one = "[[package]]\nname = \"a\"\nversion = \"1\"\n";
        assert!(reason(&format!("{one}{one}")).contains("listed twice"));
    }

    #[test]
    fn non_string_value_is_an_error() {
        assert!(reason("[[package]]\nname = a\nversion = \"1\"\n").contains("plain string"));
    }

    #[test]
    fn unclosed_array_is_an_error() {
        assert!(
            reason("[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\n \"b\",\n")
                .contains("never closed")
        );
    }

    #[test]
    fn unknown_key_with_a_multiline_value_is_an_error() {
        assert!(
            reason("[[package]]\nname = \"a\"\nversion = \"1\"\npath = [\n \"x\",\n]\n")
                .contains("unknown package key")
        );
    }

    #[test]
    fn line_without_equals_is_an_error() {
        assert!(reason("[[package]]\nname\n").contains("key = value"));
    }
}
