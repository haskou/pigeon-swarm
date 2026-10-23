// SPDX-License-Identifier: AGPL-3.0-only
//! Keeps the record-to-domain table of ADR 0011 §2.2 equal to
//! `IDENTITY_KEY_SIGNING_DOMAINS`, in both directions, so the ADR cannot name a
//! domain the code does not register, nor miss one it does.
//!
//! Like `cross_protocol`, this file holds no string literal that starts with
//! `pigeon.`: its fixtures build those strings from `PIGEON_PREFIX`.

use super::{IDENTITY_KEY_SIGNING_DOMAINS, PIGEON_PREFIX};

/// Where the table sits, relative to the workspace root.
const ADR_0011_PATH: &str = "docs/adr/0011-identity-signing-domains.md";
const TABLE_START: &str = "<!-- identity-signing-domains:start -->";
const TABLE_END: &str = "<!-- identity-signing-domains:end -->";

/// One data row: the record and its domain.
#[derive(Debug, PartialEq, Eq)]
struct RecordDomain {
    record: String,
    domain: String,
}

/// The rows between the table markers. Fails on missing or repeated markers,
/// lines that are not table rows, a domain cell that is not one backticked
/// `pigeon.` string, repeated domains or records, and an empty table.
fn parse_record_domain_table(markdown: &str) -> Result<Vec<RecordDomain>, String> {
    if markdown.matches(TABLE_START).count() != 1 || markdown.matches(TABLE_END).count() != 1 {
        return Err("the table markers must appear exactly once each".to_owned());
    }
    let (_, after_start) = markdown.split_once(TABLE_START).unwrap_or_default();
    let Some((table, _)) = after_start.split_once(TABLE_END) else {
        return Err("the end marker comes before the start marker".to_owned());
    };
    let lines: Vec<&str> = table
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.len() < 3 {
        return Err("the table has no data rows".to_owned());
    }
    let mut rows: Vec<RecordDomain> = Vec::new();
    // The first two lines are the header and the `|---|` separator.
    for line in &lines[2..] {
        let row = parse_row(line)?;
        if rows
            .iter()
            .any(|seen| seen.domain == row.domain || seen.record == row.record)
        {
            return Err(format!("listed twice: {line}"));
        }
        rows.push(row);
    }
    Ok(rows)
}

fn parse_row(line: &str) -> Result<RecordDomain, String> {
    let cells: Vec<&str> = line
        .trim()
        .strip_prefix('|')
        .and_then(|inner| inner.strip_suffix('|'))
        .ok_or_else(|| format!("not a table row: {line}"))?
        .split(" | ")
        .map(str::trim)
        .collect();
    let [record, domain_cell, _signed_message, _fixed_by] = cells.as_slice() else {
        return Err(format!("not four cells: {line}"));
    };
    let domain = domain_cell
        .strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .filter(|inner| inner.starts_with(PIGEON_PREFIX) && !inner.contains('`'))
        .ok_or_else(|| format!("domain cell is not one `pigeon.` string in backticks: {line}"))?;
    if record.is_empty() {
        return Err(format!("empty record cell: {line}"));
    }
    Ok(RecordDomain {
        record: (*record).to_owned(),
        domain: domain.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::workspace_root;
    use super::*;

    #[test]
    fn the_adr_0011_table_lists_exactly_the_identity_key_domains() {
        let markdown = fs::read_to_string(workspace_root().join(ADR_0011_PATH)).unwrap();
        let mut in_adr: Vec<String> = parse_record_domain_table(&markdown)
            .unwrap()
            .into_iter()
            .map(|row| row.domain)
            .collect();
        let mut in_code: Vec<String> = IDENTITY_KEY_SIGNING_DOMAINS
            .iter()
            .map(|domain| String::from_utf8_lossy(domain).into_owned())
            .collect();
        in_adr.sort();
        in_code.sort();
        assert_eq!(in_adr, in_code, "ADR 0011 §2.2 against the code list");
    }

    // Planted-bug controls for the parser.

    fn table(rows: &str) -> String {
        format!(
            "text\n{TABLE_START}\n| Record | Domain | Signed message | Fixed by |\n|---|---|---|---|\n{rows}{TABLE_END}\n"
        )
    }

    fn row(record: &str, purpose: &str) -> String {
        format!("| {record} | `{PIGEON_PREFIX}{purpose}.v1` | `domain \\|\\| x` | spec |\n")
    }

    #[test]
    fn the_parser_reads_rows() {
        let rows =
            parse_record_domain_table(&table(&format!("{}{}", row("`A`", "a"), row("`B`", "b"))))
                .unwrap();
        assert_eq!(
            rows,
            [
                RecordDomain {
                    record: "`A`".to_owned(),
                    domain: format!("{PIGEON_PREFIX}a.v1"),
                },
                RecordDomain {
                    record: "`B`".to_owned(),
                    domain: format!("{PIGEON_PREFIX}b.v1"),
                },
            ]
        );
    }

    #[test]
    fn the_parser_fails_loudly_on_malformed_input() {
        let one = row("`A`", "a");
        let cases = [
            ("no markers", "no table here".to_owned()),
            (
                "start marker twice",
                format!("{TABLE_START}\n{}", table(&one)),
            ),
            (
                "markers swapped",
                format!("{TABLE_END}\n{one}{TABLE_START}\n"),
            ),
            ("empty table", table("")),
            ("open row", table("| `A` | open | x | spec |\n")),
            (
                "not a pigeon string",
                table("| `A` | `other.a.v1` | x | spec |\n"),
            ),
            (
                "two strings in the cell",
                table(&format!(
                    "| `A` | `{PIGEON_PREFIX}a.v1`, `{PIGEON_PREFIX}b.v1` | x | spec |\n"
                )),
            ),
            ("too few cells", table("| `A` | x |\n")),
            (
                "too many cells",
                table(&format!("| `A` | `{PIGEON_PREFIX}a.v1` | x | y | z |\n")),
            ),
            (
                "empty record",
                table(&format!("|  | `{PIGEON_PREFIX}a.v1` | x | spec |\n")),
            ),
            ("prose inside the table", table("a sentence\n")),
            (
                "same domain twice",
                table(&format!("{one}{}", row("`B`", "a"))),
            ),
            (
                "same record twice",
                table(&format!("{one}{}", row("`A`", "b"))),
            ),
        ];
        for (name, markdown) in cases {
            assert!(
                parse_record_domain_table(&markdown).is_err(),
                "{name} was accepted"
            );
        }
    }
}
