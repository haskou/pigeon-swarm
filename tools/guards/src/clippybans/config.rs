// SPDX-License-Identifier: AGPL-3.0-only
//! Reader and writer of a member's `clippy.toml` (PS-748).
//!
//! Clippy reads the nearest `clippy.toml` only, so every member has its own
//! file. The file has one fixed shape, so a line reader is enough and
//! anything else is an error:
//!
//! ```text
//! allow-unwrap-in-tests = true
//! allow-expect-in-tests = true
//!
//! disallowed-methods = [
//!   { path = "…", reason = "…" },      # the shared entries, from the list
//!   # ---- crate-specific entries: edit only below this line (PS-748) ----
//!   { path = "…", reason = "…" },      # entries of this crate alone
//! ]
//! disallowed-types = [ … same … ]
//! ```
//!
//! Comment lines and blank lines may stand anywhere. An entry is one line.

use super::list::{FormatError, Lint, error, plain_string};

/// The line that separates the shared entries from the crate's own.
pub const CRATE_MARKER: &str =
    "  # ---- crate-specific entries: edit only below this line (PS-748) ----";

const METHODS_KEY: &str = "disallowed-methods";
const TYPES_KEY: &str = "disallowed-types";
const UNWRAP_KEY: &str = "allow-unwrap-in-tests";
const EXPECT_KEY: &str = "allow-expect-in-tests";

/// One entry of a `disallowed-*` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The clippy path.
    pub path: String,
    /// What clippy prints.
    pub reason: String,
    /// The entry carries `allow-invalid`, which hides a path that names nothing.
    pub allow_invalid: bool,
    /// 1-based line.
    pub line: usize,
}

/// One array, split at the marker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Array {
    /// The array is present.
    pub present: bool,
    /// Entries above the marker.
    pub shared: Vec<Entry>,
    /// Entries below the marker.
    pub own: Vec<Entry>,
    /// The marker line was found.
    pub has_marker: bool,
}

/// A parsed `clippy.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Value of `allow-unwrap-in-tests`, if given.
    pub allow_unwrap_in_tests: Option<bool>,
    /// Value of `allow-expect-in-tests`, if given.
    pub allow_expect_in_tests: Option<bool>,
    /// `disallowed-methods`.
    pub methods: Array,
    /// `disallowed-types`.
    pub types: Array,
}

impl Config {
    /// The array of `lint`.
    #[must_use]
    pub fn array(&self, lint: Lint) -> &Array {
        match lint {
            Lint::Methods => &self.methods,
            Lint::Types => &self.types,
        }
    }
}

/// Which array the reader is inside.
enum Inside {
    Nothing,
    Array(Lint, bool),
}

/// The `clippy.toml` in `text`.
///
/// # Errors
/// On a key other than the four above, a key given twice, a line that is not
/// a comment, a blank, a key, an entry or the closing bracket, an entry with
/// a key other than `path`, `reason` and `allow-invalid`, an entry without
/// `path` or `reason`, a string with a quote or backslash, a second marker,
/// or an array that is never closed.
pub fn parse(text: &str) -> Result<Config, FormatError> {
    let mut config = Config::default();
    let mut inside = Inside::Nothing;
    let mut last_line = 0;
    for (index, raw_line) in text.lines().enumerate() {
        let line = index + 1;
        last_line = line;
        let content = raw_line.trim();
        if raw_line == CRATE_MARKER {
            let Inside::Array(which, past_marker) = &mut inside else {
                return Err(error(line, "the crate marker is outside an array"));
            };
            if *past_marker {
                return Err(error(line, "the crate marker is given twice"));
            }
            *past_marker = true;
            array_mut(&mut config, *which).has_marker = true;
            continue;
        }
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        inside = match inside {
            Inside::Nothing => top_level(&mut config, content, line)?,
            Inside::Array(..) if content == "]" => Inside::Nothing,
            Inside::Array(which, past_marker) => {
                let entry = entry(content, line)?;
                let array = array_mut(&mut config, which);
                if past_marker {
                    array.own.push(entry);
                } else {
                    array.shared.push(entry);
                }
                Inside::Array(which, past_marker)
            }
        };
    }
    if matches!(inside, Inside::Array(..)) {
        return Err(error(last_line, "an array is never closed"));
    }
    Ok(config)
}

fn array_mut(config: &mut Config, which: Lint) -> &mut Array {
    match which {
        Lint::Methods => &mut config.methods,
        Lint::Types => &mut config.types,
    }
}

fn top_level(config: &mut Config, content: &str, line: usize) -> Result<Inside, FormatError> {
    let (key, value) = content
        .split_once('=')
        .ok_or_else(|| error(line, format!("expected `key = value`, found `{content}`")))?;
    let (key, value) = (key.trim(), value.trim());
    match key {
        UNWRAP_KEY | EXPECT_KEY => {
            let slot = if key == UNWRAP_KEY {
                &mut config.allow_unwrap_in_tests
            } else {
                &mut config.allow_expect_in_tests
            };
            if slot.is_some() {
                return Err(error(line, format!("key `{key}` given twice")));
            }
            *slot = Some(boolean(value, line)?);
            Ok(Inside::Nothing)
        }
        METHODS_KEY | TYPES_KEY => {
            let which = if key == METHODS_KEY {
                Lint::Methods
            } else {
                Lint::Types
            };
            let array = array_mut(config, which);
            if array.present {
                return Err(error(line, format!("key `{key}` given twice")));
            }
            if value != "[" {
                return Err(error(
                    line,
                    format!("`{key}` must open its array with `[` at the end of the line"),
                ));
            }
            array.present = true;
            Ok(Inside::Array(which, false))
        }
        other => Err(error(
            line,
            format!(
                "unknown key `{other}`: a member's clippy.toml holds {UNWRAP_KEY}, {EXPECT_KEY}, {METHODS_KEY} and {TYPES_KEY} only"
            ),
        )),
    }
}

fn boolean(value: &str, line: usize) -> Result<bool, FormatError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(error(
            line,
            format!("expected true or false, found `{other}`"),
        )),
    }
}

/// `{ path = "…", reason = "…" },` on one line.
fn entry(content: &str, line: usize) -> Result<Entry, FormatError> {
    let body = content.strip_suffix(',').unwrap_or(content);
    let inner = body
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .ok_or_else(|| {
            error(
                line,
                format!("expected one entry `{{ path = \"…\", reason = \"…\" }},` per line, found `{content}`"),
            )
        })?;
    let (mut path, mut reason, mut allow_invalid) = (None, None, false);
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let (key, after_key) = rest
            .split_once('=')
            .ok_or_else(|| error(line, format!("expected `key = value` in `{rest}`")))?;
        let key = key.trim();
        let after_key = after_key.trim_start();
        let (value, remainder) = if let Some(quoted) = after_key.strip_prefix('"') {
            let end = quoted
                .find('"')
                .ok_or_else(|| error(line, "a string is never closed"))?
                + 2;
            (&after_key[..end], &after_key[end..])
        } else {
            let end = after_key.find(',').unwrap_or(after_key.len());
            (after_key[..end].trim(), &after_key[end..])
        };
        match key {
            "path" if path.is_none() => path = Some(plain_string(value, line)?),
            "reason" if reason.is_none() => reason = Some(plain_string(value, line)?),
            "allow-invalid" if !allow_invalid => allow_invalid = boolean(value, line)?,
            "path" | "reason" | "allow-invalid" => {
                return Err(error(line, format!("key `{key}` given twice")));
            }
            other => {
                return Err(error(
                    line,
                    format!("unknown entry key `{other}` (known: path, reason, allow-invalid)"),
                ));
            }
        }
        rest = remainder.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else if !rest.is_empty() {
            return Err(error(
                line,
                format!("unexpected text `{rest}` after a value"),
            ));
        }
    }
    match (path, reason) {
        (Some(path), Some(reason)) => Ok(Entry {
            path,
            reason,
            allow_invalid,
            line,
        }),
        _ => Err(error(line, "an entry needs both `path` and `reason`")),
    }
}

fn entry_line(path: &str, reason: &str) -> String {
    format!("  {{ path = \"{path}\", reason = \"{reason}\" }},\n")
}

/// The text of one array: the shared entries, the marker and the crate's own.
#[must_use]
pub fn render_array(key: &str, shared: &[(&str, &str)], own: &[(String, String)]) -> String {
    let mut text = format!("{key} = [\n");
    for (path, reason) in shared {
        text.push_str(&entry_line(path, reason));
    }
    text.push_str(CRATE_MARKER);
    text.push('\n');
    for (path, reason) in own {
        text.push_str(&entry_line(path, reason));
    }
    text.push_str("]\n");
    text
}

/// The names of the two arrays, `(methods, types)`.
pub const ARRAY_KEYS: (&str, &str) = (METHODS_KEY, TYPES_KEY);

#[cfg(test)]
mod tests;
