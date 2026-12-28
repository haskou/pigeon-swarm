// SPDX-License-Identifier: AGPL-3.0-only
//! Keeps the record-to-domain table of ADR 0011 §2.2 equal to
//! `IDENTITY_KEY_SIGNING_DOMAINS`, in both directions, so the table cannot name
//! a domain the code does not register, nor miss one it does.
//!
//! Like `cross_protocol`, this file holds no string literal that starts with
//! `pigeon.`: its fixtures build those strings from `PIGEON_PREFIX`.

use super::registry::{IDENTITY_KEY_SIGNING_DOMAINS, PIGEON_PREFIX};
use crate::signing_domain::{Identity, SigningDomain};

/// Where the table sits (ADR 0011 §2.2), relative to the workspace root.
const TABLE_PATH: &str = "docs/adr/0011-identity-signing-domains.md";
const TABLE_START: &str = "<!-- identity-signing-domains:start -->";
const TABLE_END: &str = "<!-- identity-signing-domains:end -->";
/// The header and separator lines of the ADR 0011 §2.2 table, exactly.
const TABLE_HEADER: &str = "| Record | Domain | Signed message | Defined in |";
const TABLE_SEPARATOR: &str = "|---|---|---|---|";

/// One data row: the record and its domain.
#[derive(Debug, PartialEq, Eq)]
struct RecordDomain {
    record: String,
    domain: String,
}

/// The rows between the table markers. Fails on missing or repeated markers,
/// a header or separator line other than [`TABLE_HEADER`] and
/// [`TABLE_SEPARATOR`], lines that are not table rows, a domain cell that is
/// not one backticked `pigeon.` string, repeated domains or records, and an
/// empty table.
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
    let [header, separator, data @ ..] = lines.as_slice() else {
        return Err("the table has no header and separator".to_owned());
    };
    if header.trim() != TABLE_HEADER || separator.trim() != TABLE_SEPARATOR {
        return Err(format!(
            "the table must start with `{TABLE_HEADER}` and `{TABLE_SEPARATOR}`"
        ));
    }
    if data.is_empty() {
        return Err("the table has no data rows".to_owned());
    }
    let mut rows: Vec<RecordDomain> = Vec::new();
    for line in data {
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
    let [record, domain_cell, _signed_message, _defined_in] = cells.as_slice() else {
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

/// Compares the domains of the table in `markdown` with `code`, in both
/// directions: every table domain is in `code` and every `code` domain has a
/// row. The error names the domains that only one side has.
fn table_matches(markdown: &str, code: &[SigningDomain<Identity>]) -> Result<(), String> {
    let mut in_table: Vec<String> = parse_record_domain_table(markdown)?
        .into_iter()
        .map(|row| row.domain)
        .collect();
    let mut in_code: Vec<String> = code
        .iter()
        .map(|domain| String::from_utf8_lossy(domain.as_bytes()).into_owned())
        .collect();
    in_table.sort();
    in_code.sort();
    if in_table == in_code {
        return Ok(());
    }
    let only_in_table: Vec<&String> = in_table
        .iter()
        .filter(|domain| !in_code.contains(domain))
        .collect();
    let only_in_code: Vec<&String> = in_code
        .iter()
        .filter(|domain| !in_table.contains(domain))
        .collect();
    Err(format!(
        "ADR 0011 §2.2 against IDENTITY_KEY_SIGNING_DOMAINS: only in the table {only_in_table:?}, \
         only in the code {only_in_code:?}"
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::scan::workspace_root;
    use super::*;

    fn adr() -> String {
        fs::read_to_string(workspace_root().join(TABLE_PATH)).unwrap()
    }

    #[test]
    fn the_spec_table_lists_exactly_the_identity_key_domains() {
        assert_eq!(table_matches(&adr(), IDENTITY_KEY_SIGNING_DOMAINS), Ok(()));
    }

    // Planted-bug controls of the comparison, on the real spec text.

    #[test]
    fn a_planted_extra_row_in_the_spec_table_fails_the_comparison() {
        let extra = format!("| Planted | `{PIGEON_PREFIX}planted.v1` | x | §3.9.2 |\n{TABLE_END}");
        let planted = adr().replacen(TABLE_END, &extra, 1);
        assert_ne!(planted, adr(), "the end marker was not found");
        assert!(table_matches(&planted, IDENTITY_KEY_SIGNING_DOMAINS).is_err());
    }

    #[test]
    fn a_dropped_row_of_the_spec_table_fails_the_comparison() {
        let text = adr();
        let first_row = text
            .split_once(TABLE_START)
            .and_then(|(_, after)| {
                after
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .nth(2)
            })
            .expect("the spec table has a data row")
            .to_owned();
        let dropped = text.replacen(&format!("{first_row}\n"), "", 1);
        assert_ne!(dropped, text, "the first data row was not found");
        assert!(table_matches(&dropped, IDENTITY_KEY_SIGNING_DOMAINS).is_err());
    }

    #[test]
    fn a_domain_missing_from_the_code_list_fails_the_comparison() {
        let shorter = &IDENTITY_KEY_SIGNING_DOMAINS[1..];
        assert!(table_matches(&adr(), shorter).is_err());
    }

    // Planted-bug controls for the parser.

    fn table(rows: &str) -> String {
        format!("text\n{TABLE_START}\n{TABLE_HEADER}\n{TABLE_SEPARATOR}\n{rows}{TABLE_END}\n")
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
            ("end marker twice", format!("{}{TABLE_END}\n", table(&one))),
            (
                "markers swapped",
                format!("{TABLE_END}\n{TABLE_HEADER}\n{TABLE_SEPARATOR}\n{one}{TABLE_START}\n"),
            ),
            (
                "the old ADR 0011 header",
                format!(
                    "{TABLE_START}\n| Record | Domain | Signed message | Fixed by |\n{TABLE_SEPARATOR}\n{one}{TABLE_END}\n"
                ),
            ),
            (
                "no separator",
                format!("{TABLE_START}\n{TABLE_HEADER}\n{one}{TABLE_END}\n"),
            ),
            ("no header", format!("{TABLE_START}\n{TABLE_END}\n")),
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
