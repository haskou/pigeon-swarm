// SPDX-License-Identifier: AGPL-3.0-only
//! The key types the lint forbids outside the key adapter, read from the single list that already
//! bans them for clippy: the `disallowed-types` rows of `crates/crypto/clippy.toml` whose path starts
//! at a libsignal crate (PS-785 A3). There is no second list (SL-PS799 holder, KEY TYPES).

use thiserror::Error;
use toml::{Table, Value};

/// Crate-name prefix of the libsignal crates whose rows are key types.
pub const LIBSIGNAL_CRATE_PREFIX: &str = "libsignal_";

/// Why the key rows could not be read. Every case fails the lint: a silent empty list forbids nothing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RowsError {
    /// The file is not valid TOML.
    #[error("clippy.toml is not valid TOML: {0}")]
    Syntax(String),
    /// `disallowed-types` is absent or is not an array.
    #[error("clippy.toml has no `disallowed-types` array")]
    NoDisallowedTypes,
    /// An entry is neither a string nor a table with a string `path`.
    #[error("disallowed-types entry {0} has no string `path`")]
    BadEntry(usize),
    /// A key path is not `crate::module::Type` (at least two segments, no empty segment).
    #[error("key path `{0}` is not a `crate::...::Type` path")]
    BadPath(String),
    /// The same key path appears twice.
    #[error("key path `{0}` is listed twice")]
    Duplicate(String),
    /// The file has no row for a libsignal type at all.
    #[error("clippy.toml has no `disallowed-types` row for a libsignal key type")]
    NoKeyRows,
}

/// One key type as a path of segments, e.g. `["libsignal_core", "curve", "PublicKey"]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyPath(pub Vec<String>);

impl KeyPath {
    /// The path as written in `clippy.toml`.
    #[must_use]
    pub fn display(&self) -> String {
        self.0.join("::")
    }
}

/// Reads the key rows of a `clippy.toml` text: every `disallowed-types` path whose first segment
/// starts with [`LIBSIGNAL_CRATE_PREFIX`], in file order.
///
/// # Errors
/// Malformed TOML, a missing array, a malformed entry or path, a duplicate, or no key row at all.
pub fn key_paths(clippy_toml: &str) -> Result<Vec<KeyPath>, RowsError> {
    let document: Table = clippy_toml
        .parse()
        .map_err(|error: toml::de::Error| RowsError::Syntax(error.message().to_owned()))?;
    let entries = document
        .get("disallowed-types")
        .and_then(Value::as_array)
        .ok_or(RowsError::NoDisallowedTypes)?;
    let mut paths: Vec<KeyPath> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let text = match entry {
            Value::String(path) => path.as_str(),
            Value::Table(table) => table
                .get("path")
                .and_then(Value::as_str)
                .ok_or(RowsError::BadEntry(index))?,
            _ => return Err(RowsError::BadEntry(index)),
        };
        if !text.starts_with(LIBSIGNAL_CRATE_PREFIX) {
            continue;
        }
        let segments: Vec<String> = text.split("::").map(str::to_owned).collect();
        if segments.len() < 2 || segments.iter().any(String::is_empty) {
            return Err(RowsError::BadPath(text.to_owned()));
        }
        let path = KeyPath(segments);
        if paths.contains(&path) {
            return Err(RowsError::Duplicate(text.to_owned()));
        }
        paths.push(path);
    }
    if paths.is_empty() {
        return Err(RowsError::NoKeyRows);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS: &str = r#"
disallowed-types = [
  { path = "libsignal_core::curve::PublicKey", reason = "x" },
  "libsignal_protocol::IdentityKey",
  { path = "argon2::Argon2", reason = "not a key" },
]
"#;

    #[test]
    fn only_libsignal_rows_are_key_paths_in_file_order() {
        let paths = key_paths(ROWS).expect("rows parse");
        let shown: Vec<String> = paths.iter().map(KeyPath::display).collect();
        assert_eq!(
            shown,
            [
                "libsignal_core::curve::PublicKey",
                "libsignal_protocol::IdentityKey"
            ]
        );
    }

    #[test]
    fn a_file_without_key_rows_is_refused() {
        let text = "disallowed-types = [{ path = \"argon2::Argon2\", reason = \"x\" }]";
        assert_eq!(key_paths(text), Err(RowsError::NoKeyRows));
    }

    #[test]
    fn a_missing_array_is_refused() {
        assert_eq!(
            key_paths("allow-unwrap-in-tests = true"),
            Err(RowsError::NoDisallowedTypes)
        );
    }

    #[test]
    fn malformed_toml_is_refused() {
        assert!(matches!(
            key_paths("disallowed-types = ["),
            Err(RowsError::Syntax(_))
        ));
    }

    #[test]
    fn an_entry_without_a_path_is_refused() {
        assert_eq!(
            key_paths("disallowed-types = [{ reason = \"x\" }]"),
            Err(RowsError::BadEntry(0))
        );
        assert_eq!(
            key_paths("disallowed-types = [3]"),
            Err(RowsError::BadEntry(0))
        );
    }

    #[test]
    fn a_one_segment_or_empty_segment_path_is_refused() {
        assert_eq!(
            key_paths("disallowed-types = [\"libsignal_core\"]"),
            Err(RowsError::BadPath("libsignal_core".to_owned()))
        );
        assert_eq!(
            key_paths("disallowed-types = [\"libsignal_core::::Key\"]"),
            Err(RowsError::BadPath("libsignal_core::::Key".to_owned()))
        );
    }

    #[test]
    fn a_repeated_key_path_is_refused() {
        let text = "disallowed-types = [\"libsignal_core::curve::PublicKey\", \"libsignal_core::curve::PublicKey\"]";
        assert_eq!(
            key_paths(text),
            Err(RowsError::Duplicate(
                "libsignal_core::curve::PublicKey".to_owned()
            ))
        );
    }
}
