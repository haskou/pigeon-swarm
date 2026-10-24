// SPDX-License-Identifier: AGPL-3.0-only
//! The rule of the scan: which SQL statements it looks for, and how the string
//! literals of Rust source are read as SQL to find them.
//!
//! The literals of one Rust statement (the tokens between two of `;`, `{` and
//! `}`) are read as SQL so that `concat!`, `format!`, `.join(...)` and a plain
//! split over several literals all end up as one text. The literals are joined
//! with nothing (a word split over two literals) and with a space (two words in
//! two literals) and the result is read from the start of every literal, with
//! the extra starts of `sql_reading_tests`. That is exact (the oracle test
//! `the_linear_scan_finds_what_the_exhaustive_scan_finds` compares it with
//! trying every run of adjacent literals) and takes time linear in the size of
//! the statement (PS-428; PS-423 had a cap of 16 literals per run, and trying
//! every run is cubic: 134 s for 600).

use super::rust_lexer_tests::{Token, lex};
use super::scan_error_tests::ScanError;
use super::sql_reading_tests::visit_readings;
use super::sql_tokenizer_tests::{SqlToken, contains_statement, sql_tokens};

/// The statements that replace a row by deleting it, as lowercase SQL words.
/// `or replace` is the statement form (`INSERT OR REPLACE`, `UPDATE OR
/// REPLACE`) and the column or table constraint form is `on conflict replace`;
/// `replace into` is the short statement.
pub(super) const REPLACING_STATEMENTS: [&str; 3] =
    ["or replace", "replace into", "on conflict replace"];

/// The string literals of every Rust statement of `tokens`, in order. A
/// statement ends at `;`, `{` or `}`: the arguments of one `format!`, `concat!`
/// or `.join(...)` call are inside one.
pub(super) fn literals_per_statement(tokens: &[Token]) -> Vec<Vec<&str>> {
    let mut statements = vec![Vec::new()];
    for token in tokens {
        match token {
            Token::Text(text) => {
                if let Some(current) = statements.last_mut() {
                    current.push(text.as_str());
                }
            }
            Token::Punct(';' | '{' | '}') => statements.push(Vec::new()),
            Token::Word(_) | Token::Punct(_) => {}
        }
    }
    statements
}

/// Adds to `found` every replacing statement in the SQL `tokens`.
fn add_matches(tokens: &[SqlToken], found: &mut Vec<&'static str>) {
    for statement in REPLACING_STATEMENTS {
        if !found.contains(&statement) && contains_statement(tokens, statement) {
            found.push(statement);
        }
    }
}

/// Adds to `found` every replacing statement in the SQL `text`.
pub(super) fn add_statements(text: &str, placeholders: bool, found: &mut Vec<&'static str>) {
    add_matches(&sql_tokens(text, placeholders), found);
}

/// The text of `literals` joined with `separator`, the character index where
/// each literal starts and the one where each but the last ends.
fn joined(literals: &[&str], separator: &str) -> (String, Vec<usize>, Vec<usize>) {
    let mut text = String::new();
    let mut length = 0;
    let (mut starts, mut cuts) = (Vec::new(), Vec::new());
    for (index, literal) in literals.iter().enumerate() {
        if index > 0 {
            text.push_str(separator);
            length += separator.chars().count();
        }
        starts.push(length);
        text.push_str(literal);
        length += literal.chars().count();
        cuts.push(length);
    }
    cuts.pop();
    (text, starts, cuts)
}

/// Adds to `found` every replacing statement the adjacent `literals` of one
/// Rust statement can make, joined with nothing and with a space.
pub(super) fn add_literal_statements(literals: &[&str], found: &mut Vec<&'static str>) {
    for separator in ["", " "] {
        let (text, starts, cuts) = joined(literals, separator);
        visit_readings(&text, &starts, &cuts, true, |tokens| {
            add_matches(tokens, found);
        });
    }
}

/// The replacing statements the string literals of `tokens` make.
pub(super) fn statements_in_tokens(tokens: &[Token]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for literals in literals_per_statement(tokens) {
        add_literal_statements(&literals, &mut found);
    }
    found
}

/// The replacing statements that Rust `source` contains, read from its own
/// literals. Files it includes are not followed here: see `include_walk_tests`.
pub(super) fn replacing_statements(source: &str) -> Result<Vec<&'static str>, ScanError> {
    Ok(statements_in_tokens(&lex(source)?))
}

#[test]
fn literals_are_grouped_by_the_rust_statement_they_are_in() {
    let tokens = lex("a(\"x\", \"y\"); b { \"z\" } \"w\"").unwrap();
    assert_eq!(
        literals_per_statement(&tokens),
        [vec!["x", "y"], vec![], vec!["z"], vec!["w"]]
    );
}

#[test]
fn the_joined_text_says_where_each_literal_starts_and_ends() {
    assert_eq!(
        joined(&["ab", "é", "c"], " "),
        ("ab é c".to_owned(), vec![0, 3, 5], vec![2, 4])
    );
    assert_eq!(
        joined(&["ab", "é", "c"], ""),
        ("abéc".to_owned(), vec![0, 2, 3], vec![2, 3])
    );
    assert_eq!(joined(&[], ""), (String::new(), Vec::new(), Vec::new()));
}
