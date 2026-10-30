// SPDX-License-Identifier: AGPL-3.0-only
//! Reader of the generated tables: [`split`] cuts them out of the list text,
//! [`table`] reads one. Strict, like the rest of the list reader: a line that
//! is not `key = "text"`, `key = number` or an array entry is an error.

use super::block::{Applies, Block, Closure, Generated, SelectorKind, Spec, Stamp, Table};
use super::stamp::Fields;
use crate::clippybans::FormatError;

/// A table cut out of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// First line (0-based).
    pub start: usize,
    /// One past the last line of the table (trailing blank and comment lines
    /// are not part of it).
    pub end: usize,
    /// The table.
    pub table: Table,
}

const HEADERS: [&str; 3] = [
    "[[generated]]",
    "[[generated-closure]]",
    "[[generated-stamp]]",
];

enum Value {
    Text(String),
    Number(u64),
    List(Vec<String>),
}

fn fail(line: usize, reason: impl Into<String>) -> FormatError {
    FormatError {
        line,
        reason: reason.into(),
    }
}

fn plain(value: &str, line: usize) -> Result<String, FormatError> {
    value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|body| !body.contains(['"', '\\']))
        .map(str::to_owned)
        .ok_or_else(|| {
            fail(
                line,
                format!("expected a plain string (no quote, no backslash), found `{value}`"),
            )
        })
}

/// Cuts every generated table out of `text`. Returns the text with those
/// lines blanked (so line numbers of the rest stay true) and the tables.
///
/// # Errors
/// On any table that does not read.
pub fn split(text: &str) -> Result<(String, Vec<Segment>), FormatError> {
    let lines: Vec<&str> = text.lines().collect();
    let mut segments = Vec::new();
    let mut blanked: Vec<&str> = lines.clone();
    let mut index = 0;
    while index < lines.len() {
        if !HEADERS.contains(&lines[index].trim()) {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < lines.len() && !lines[index].trim_start().starts_with('[') {
            index += 1;
        }
        let mut end = index;
        while end > start + 1 && {
            let last = lines[end - 1].trim();
            last.is_empty() || last.starts_with('#')
        } {
            end -= 1;
        }
        segments.push(Segment {
            start,
            end,
            table: table(&lines[start..end], start + 1)?,
        });
        for line in &mut blanked[start..end] {
            *line = "";
        }
    }
    let mut rest = blanked.join("\n");
    rest.push('\n');
    Ok((rest, segments))
}

fn fields(lines: &[&str], first_line: usize) -> Result<Vec<(String, Value)>, FormatError> {
    let mut found: Vec<(String, Value)> = Vec::new();
    let mut open: Option<(String, Vec<String>)> = None;
    for (offset, raw) in lines.iter().enumerate().skip(1) {
        let line = first_line + offset;
        let content = raw.trim();
        if let Some((key, items)) = &mut open {
            if content == "]" {
                found.push((key.clone(), Value::List(std::mem::take(items))));
                open = None;
            } else {
                let item = content.strip_suffix(',').unwrap_or(content);
                items.push(plain(item, line)?);
            }
            continue;
        }
        if content.is_empty() {
            continue;
        }
        let (key, value) = content
            .split_once('=')
            .ok_or_else(|| fail(line, format!("expected `key = value`, found `{content}`")))?;
        let (key, value) = (key.trim(), value.trim());
        if !key.chars().all(|k| k.is_ascii_lowercase() || k == '-') || key.is_empty() {
            return Err(fail(line, format!("bad key `{key}`")));
        }
        if found.iter().any(|(known, _)| known == key)
            || open.as_ref().is_some_and(|(known, _)| known == key)
        {
            return Err(fail(line, format!("key `{key}` given twice")));
        }
        if value == "[" {
            open = Some((key.to_owned(), Vec::new()));
        } else if value.starts_with('"') {
            found.push((key.to_owned(), Value::Text(plain(value, line)?)));
        } else {
            let number = value.parse().map_err(|_| {
                fail(
                    line,
                    format!("`{key}`: `{value}` is neither a string nor a number"),
                )
            })?;
            found.push((key.to_owned(), Value::Number(number)));
        }
    }
    if open.is_some() {
        return Err(fail(first_line + lines.len(), "an array is not closed"));
    }
    Ok(found)
}

struct Reader {
    line: usize,
    values: Vec<(String, Value)>,
}

impl Reader {
    fn take(&mut self, key: &str) -> Option<Value> {
        let position = self.values.iter().position(|(name, _)| name == key)?;
        Some(self.values.remove(position).1)
    }

    fn text(&mut self, key: &str) -> Result<String, FormatError> {
        match self.take(key) {
            Some(Value::Text(text)) if !text.trim().is_empty() => Ok(text),
            _ => Err(fail(
                self.line,
                format!("missing, empty or not a string: `{key}`"),
            )),
        }
    }

    fn optional_text(&mut self, key: &str) -> Result<Option<String>, FormatError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Text(text)) if !text.trim().is_empty() => Ok(Some(text)),
            Some(_) => Err(fail(self.line, format!("`{key}` is empty or not a string"))),
        }
    }

    fn number(&mut self, key: &str) -> Result<Option<u64>, FormatError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Number(number)) => Ok(Some(number)),
            Some(_) => Err(fail(self.line, format!("`{key}` is not a number"))),
        }
    }

    fn list(&mut self, key: &str) -> Result<Option<Vec<String>>, FormatError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::List(items)) => Ok(Some(items)),
            Some(_) => Err(fail(self.line, format!("`{key}` is not an array"))),
        }
    }

    fn finish(&self) -> Result<(), FormatError> {
        match self.values.first() {
            None => Ok(()),
            Some((key, _)) => Err(fail(self.line, format!("unknown key `{key}`"))),
        }
    }
}

/// Reads the table in `lines` (the header first); `first_line` is the 1-based
/// line number of the header.
///
/// # Errors
/// On a malformed, incomplete or half-generated table.
pub fn table(lines: &[&str], first_line: usize) -> Result<Table, FormatError> {
    let header = lines[0].trim();
    let mut reader = Reader {
        line: first_line,
        values: fields(lines, first_line)?,
    };
    if header == "[[generated-stamp]]" {
        return stamp(&mut reader);
    }
    if header == "[[generated-closure]]" {
        let closure = Closure {
            line: first_line,
            member: reader.text("member")?,
            docs_package: reader.text("docs-package")?,
            docs_version: reader.text("docs-version")?,
            extra_features: reader.optional_text("extra-features")?,
            triples: reader.optional_text("triples")?,
            triples_reason: reader.optional_text("triples-reason")?,
            store: reader.optional_text("store")?,
            crates: reader.list("crates")?,
            dependents: reader.list("dependents")?,
            unread: reader.list("unread")?,
        };
        reader.finish()?;
        return Ok(Table::Closure(closure));
    }
    let spec = Spec {
        id: reader.text("id")?,
        selector: selector(&reader.text("selector")?, first_line)?,
        item: reader.text("item")?,
        package: reader.text("package")?,
        version: reader.text("version")?,
        member: reader.text("member")?,
        triples: reader
            .optional_text("triples")?
            .unwrap_or_else(|| "all".to_owned()),
        applies: applies(&reader.text("applies-to")?, first_line)?,
        consumer: reader.text("consumer")?,
        reason: reader.text("reason")?,
        source: reader.text("source")?,
    };
    let generated = generated(&mut reader)?;
    reader.finish()?;
    Ok(Table::Block(Box::new(Block {
        line: first_line,
        spec,
        generated,
    })))
}

fn stamp(reader: &mut Reader) -> Result<Table, FormatError> {
    let line = reader.line;
    let toolchain = reader.optional_text("toolchain")?;
    let nightly = reader.optional_text("nightly")?;
    let format_version = reader.number("format-version")?;
    let tool_sha = reader.optional_text("tool-sha")?;
    let locked = reader.optional_text("locked")?;
    let std_dependents = reader.optional_text("std-dependents")?;
    let std_unread = reader.list("std-unread")?;
    let features = reader.list("features")?;
    let none_given = [
        toolchain.is_none(),
        nightly.is_none(),
        format_version.is_none(),
        tool_sha.is_none(),
        locked.is_none(),
        std_dependents.is_none(),
        std_unread.is_none(),
        features.is_none(),
    ]
    .iter()
    .all(|missing| *missing);
    let fields = match (
        toolchain,
        nightly,
        format_version,
        tool_sha,
        locked,
        std_dependents,
        std_unread,
        features,
    ) {
        (
            Some(toolchain),
            Some(nightly),
            Some(format_version),
            Some(tool_sha),
            Some(locked),
            Some(std_dependents),
            Some(std_unread),
            Some(features),
        ) => Some(Fields {
            toolchain,
            nightly,
            format_version,
            tool_sha,
            locked,
            std_dependents,
            std_unread,
            features,
        }),
        _ if none_given => None,
        _ => {
            return Err(fail(
                line,
                "half-generated stamp: every key comes together; run just clippy-sets-regenerate",
            ));
        }
    };
    reader.finish()?;
    Ok(Table::Stamp(Stamp { line, fields }))
}

fn selector(text: &str, line: usize) -> Result<SelectorKind, FormatError> {
    SelectorKind::ALL
        .iter()
        .find(|(name, _)| *name == text)
        .map(|(_, kind)| *kind)
        .ok_or_else(|| fail(line, format!("unknown selector `{text}` (known: methods-of, module-functions, module-items, module-surface, returning, taking-bound)")))
}

fn applies(text: &str, line: usize) -> Result<Applies, FormatError> {
    match text {
        "none" => Ok(Applies::None),
        "all" => Ok(Applies::All),
        other => Err(fail(
            line,
            format!(
                "`applies-to = \"{other}\"`: only `none` (staged) and `all` exist; a per-member exception list comes with the first card that needs one"
            ),
        )),
    }
}

fn generated(reader: &mut Reader) -> Result<Option<Generated>, FormatError> {
    let features = reader.optional_text("features")?;
    let triples = reader.optional_text("generated-triples")?;
    let nightly = reader.optional_text("nightly")?;
    let format_version = reader.number("format-version")?;
    let excluded = reader.optional_text("excluded")?;
    let unsourced = reader.optional_text("unsourced")?;
    let entries = reader.number("entries")?;
    let checksum = reader.optional_text("checksum")?;
    let paths = reader.list("paths")?;
    let none_given = [
        features.is_none(),
        triples.is_none(),
        nightly.is_none(),
        format_version.is_none(),
        excluded.is_none(),
        unsourced.is_none(),
        entries.is_none(),
        checksum.is_none(),
        paths.is_none(),
    ]
    .iter()
    .all(|missing| *missing);
    match (
        features,
        triples,
        nightly,
        format_version,
        excluded,
        unsourced,
        entries,
        checksum,
        paths,
    ) {
        (
            Some(features),
            Some(triples),
            Some(nightly),
            Some(format_version),
            Some(excluded),
            Some(unsourced),
            Some(entries),
            Some(checksum),
            Some(paths),
        ) => Ok(Some(Generated {
            features,
            triples,
            nightly,
            format_version,
            excluded,
            unsourced,
            entries,
            checksum,
            paths,
        })),
        _ if none_given => Ok(None),
        _ => Err(fail(
            reader.line,
            "half-generated table: features, generated-triples, nightly, format-version, excluded, unsourced, entries, checksum and paths come together; run just clippy-sets-regenerate",
        )),
    }
}
