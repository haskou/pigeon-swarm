// SPDX-License-Identifier: AGPL-3.0-only
//! The registry table of ADR 0001 section 2.3.1: its parser, and the tests that
//! hold it equal to the lists of `registry` in both directions (string, byte
//! count, kind, and whether the code defines the string yet).

use super::registry::{Kind, PIGEON_PREFIX};

/// The value of the registry table's "Defined in" cell for a string in
/// [`DESIGNED_NOT_YET_IN_CODE`]; a note may follow, such as the crate that
/// will define it.
const NOT_YET_IN_CODE: &str = "not yet in code";

const REGISTRY_TABLE_START: &str = "<!-- pigeon-string-registry:start -->";
const REGISTRY_TABLE_END: &str = "<!-- pigeon-string-registry:end -->";

impl Kind {
    fn from_table_cell(cell: &str) -> Option<Self> {
        match cell {
            "HKDF info" => Some(Self::HkdfInfo),
            "hash prefix" => Some(Self::HashPrefix),
            "signing domain (device auth key)" => Some(Self::SigningDomain),
            "signing domain (identity key)" => Some(Self::IdentitySigningDomain),
            "signing domain (node network key)" => Some(Self::NodeKeySigningDomain),
            "signing domain (mailbox key)" => Some(Self::MailboxKeySigningDomain),
            "signing domain (mailbox write key)" => Some(Self::MailboxWriteKeySigningDomain),
            "hash-to-curve DST" => Some(Self::HashToCurveDst),
            "hardware input" => Some(Self::HardwareInput),
            "AEAD associated data" => Some(Self::AeadAssociatedData),
            _ => None,
        }
    }
}

/// One data row of the registry table.
#[derive(Debug, PartialEq, Eq)]
struct RegistryRow {
    string: String,
    bytes: usize,
    kind: Kind,
    /// The "Defined in" cell.
    defined_in: String,
}

/// The rows between the registry table markers. Fails on missing or repeated
/// markers, lines that are not table rows, malformed cells, unknown kinds,
/// repeated strings, and an empty table.
fn parse_registry_table(markdown: &str) -> Result<Vec<RegistryRow>, String> {
    if markdown.matches(REGISTRY_TABLE_START).count() != 1
        || markdown.matches(REGISTRY_TABLE_END).count() != 1
    {
        return Err("the table markers must appear exactly once each".to_owned());
    }
    let (_, after_start) = markdown
        .split_once(REGISTRY_TABLE_START)
        .unwrap_or_default();
    let Some((table, _)) = after_start.split_once(REGISTRY_TABLE_END) else {
        return Err("the end marker comes before the start marker".to_owned());
    };
    let lines: Vec<&str> = table
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() < 3 {
        return Err("the table has no data rows".to_owned());
    }
    let mut rows = Vec::new();
    // The first two lines are the header and the `|---|` separator.
    for line in &lines[2..] {
        let row = parse_registry_row(line)?;
        if rows
            .iter()
            .any(|seen: &RegistryRow| seen.string == row.string)
        {
            return Err(format!("`{}` is listed twice", row.string));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn parse_registry_row(line: &str) -> Result<RegistryRow, String> {
    let cells: Vec<&str> = line
        .trim()
        .strip_prefix('|')
        .and_then(|inner| inner.strip_suffix('|'))
        .ok_or_else(|| format!("not a table row: {line}"))?
        .split(" | ")
        .map(str::trim)
        .collect();
    let [
        string_cell,
        bytes_cell,
        kind_cell,
        _input_cell,
        defined_in_cell,
        ..,
    ] = cells.as_slice()
    else {
        return Err(format!("too few cells: {line}"));
    };
    let string = string_cell
        .strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .filter(|inner| inner.starts_with(PIGEON_PREFIX))
        .ok_or_else(|| format!("first cell is not a `pigeon.` string in backticks: {line}"))?;
    let bytes = bytes_cell
        .parse()
        .map_err(|_| format!("byte count is not a number: {line}"))?;
    let kind = Kind::from_table_cell(kind_cell).ok_or_else(|| format!("unknown kind: {line}"))?;
    Ok(RegistryRow {
        string: string.to_owned(),
        bytes,
        kind,
        defined_in: (*defined_in_cell).to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::REGISTRY_PATH;
    use super::super::registry::{DESIGNED_NOT_YET_IN_CODE, registered_strings};
    use super::super::scan::workspace_root;
    use super::*;

    #[test]
    fn the_spec_registry_matches_the_code() {
        let markdown = fs::read_to_string(workspace_root().join(REGISTRY_PATH)).unwrap();
        let rows = parse_registry_table(&markdown).unwrap();
        let registered = registered_strings();
        for row in &rows {
            assert_eq!(
                row.bytes,
                row.string.len(),
                "byte count of `{}` in the registry",
                row.string
            );
            assert!(
                registered.contains(&(row.string.clone(), row.kind)),
                "registry row {row:?} is not in the lists (or has another kind)"
            );
        }
        for (string, kind) in &registered {
            assert!(
                rows.iter()
                    .any(|row| row.string == *string && row.kind == *kind),
                "`{string}` ({kind:?}) is registered but has no registry row"
            );
        }
    }

    #[test]
    fn the_spec_marks_exactly_the_designed_strings_as_not_yet_in_code() {
        let markdown = fs::read_to_string(workspace_root().join(REGISTRY_PATH)).unwrap();
        for row in parse_registry_table(&markdown).unwrap() {
            let designed = DESIGNED_NOT_YET_IN_CODE.contains(&row.string.as_str());
            assert_eq!(
                row.defined_in.starts_with(NOT_YET_IN_CODE),
                designed,
                "registry \"Defined in\" cell of `{}`: {}",
                row.string,
                row.defined_in
            );
        }
    }

    // Planted-bug controls for the registry parser.

    fn registry_table(rows: &str) -> String {
        format!(
            "text\n{REGISTRY_TABLE_START}\n| String | Bytes | Kind | Input | Defined in | Use |\n|---|---|---|---|---|---|\n{rows}{REGISTRY_TABLE_END}\n"
        )
    }

    #[test]
    fn the_registry_parser_reads_rows() {
        let rows = parse_registry_table(&registry_table(
            "| `pigeon.a.v1` | 11 | HKDF info | i | d | x |\n| `pigeon.b.v1` | 11 | signing domain (device auth key) | i | not yet in code | y \\|\\| z |\n",
        ))
        .unwrap();
        assert_eq!(
            rows,
            [
                RegistryRow {
                    string: "pigeon.a.v1".to_owned(),
                    bytes: 11,
                    kind: Kind::HkdfInfo,
                    defined_in: "d".to_owned(),
                },
                RegistryRow {
                    string: "pigeon.b.v1".to_owned(),
                    bytes: 11,
                    kind: Kind::SigningDomain,
                    defined_in: "not yet in code".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn the_registry_parser_fails_loudly_on_malformed_input() {
        let one_row = "| `pigeon.a.v1` | 11 | HKDF info | i | d | x |\n";
        let cases = [
            ("no markers", "no table here".to_owned()),
            (
                "start marker twice",
                format!("{REGISTRY_TABLE_START}\n{}", registry_table(one_row)),
            ),
            (
                "end marker twice",
                format!("{}{REGISTRY_TABLE_END}\n", registry_table(one_row)),
            ),
            (
                "markers swapped",
                format!("{REGISTRY_TABLE_END}\n{one_row}{REGISTRY_TABLE_START}\n"),
            ),
            ("empty table", registry_table("")),
            (
                "unknown kind",
                registry_table("| `pigeon.a.v1` | 11 | signing key | i | d | x |\n"),
            ),
            (
                "no backticks",
                registry_table("| pigeon.a.v1 | 11 | HKDF info | i | d | x |\n"),
            ),
            (
                "not a pigeon string",
                registry_table("| `other.a.v1` | 11 | HKDF info | i | d | x |\n"),
            ),
            (
                "byte count not a number",
                registry_table("| `pigeon.a.v1` | eleven | HKDF info | i | d | x |\n"),
            ),
            ("too few cells", registry_table("| `pigeon.a.v1` | 11 |\n")),
            (
                "no \"Defined in\" cell",
                registry_table("| `pigeon.a.v1` | 11 | HKDF info | i |\n"),
            ),
            ("prose inside the table", registry_table("a sentence\n")),
            (
                "duplicate row",
                registry_table(&format!("{one_row}{one_row}")),
            ),
        ];
        for (name, markdown) in cases {
            assert!(
                parse_registry_table(&markdown).is_err(),
                "{name} was accepted"
            );
        }
    }
}
