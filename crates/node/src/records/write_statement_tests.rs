// SPDX-License-Identifier: AGPL-3.0-only
//! PS-390 review: no record store replaces a row by deleting it first.
//!
//! The `AFTER DELETE` trigger on `identity_docs` frees the admitted place of its
//! account (`identity_doc::admitted`). `INSERT OR REPLACE` and `REPLACE INTO`
//! remove the old row as part of the statement, and SQLite runs delete triggers
//! for that only when `recursive_triggers` is on, which it is not. A write of
//! the records of this module that used them would skip the trigger and leave
//! the counter and the table disagreeing. The stores write with
//! `INSERT ... ON CONFLICT DO UPDATE` (`versioned::write`), which is an update
//! of the row and not a delete.
//!
//! The scan reads every non-test source file under `records/`, found from the
//! directory, so a new store is covered without a list to update.

use std::fs;
use std::path::{Path, PathBuf};

/// The statements that replace a row by deleting it, in the normal form of
/// [`code_of`]: lowercase, one space between words. `or replace` is the
/// statement form (`INSERT OR REPLACE`, `UPDATE OR REPLACE`) and the column or
/// table constraint form is `on conflict replace`; `replace into` is the
/// short statement.
const REPLACING_STATEMENTS: [&str; 3] = ["or replace", "replace into", "on conflict replace"];

/// `source` without the lines that are comments (a doc may name the forbidden
/// statement).
fn without_comment_lines(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `source` with every Rust string line continuation removed: a backslash
/// before a line break takes the break and the next line's indentation out of
/// the string, so `"OR \<newline>   REPLACE"` is the text `OR REPLACE`. An
/// escaped backslash before a line break is not a continuation.
fn without_continuations(source: &str) -> String {
    let mut kept = String::with_capacity(source.len());
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        match (character, characters.peek().copied()) {
            ('\\', Some('\\')) => {
                kept.push(character);
                kept.extend(characters.next());
            }
            ('\\', Some('\n')) => {
                let _ = characters.next();
                while characters.next_if(|next| next.is_whitespace()).is_some() {}
            }
            _ => kept.push(character),
        }
    }
    kept
}

/// `source` with every `/* ... */` replaced by a space, as SQL reads it: a
/// block comment between two words only separates them. An unterminated one
/// takes the rest of the text.
fn without_block_comments(source: &str) -> String {
    let mut kept = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(start) = rest.find("/*") {
        kept.push_str(&rest[..start]);
        kept.push(' ');
        rest = rest[start + 2..]
            .split_once("*/")
            .map_or("", |(_, after)| after);
    }
    kept.push_str(rest);
    kept
}

/// The code of `source` as one lowercase line with single spaces: comment
/// lines are dropped, string continuations are joined, and SQL split over lines
/// or padded with spaces is still found. With `block_comments_removed` the
/// `/* ... */` spans are taken out too.
fn code_of(source: &str, block_comments_removed: bool) -> String {
    let joined = without_continuations(&without_comment_lines(source));
    let text = if block_comments_removed {
        without_block_comments(&joined)
    } else {
        joined
    };
    text.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The replacing statements that `source` contains, read both with and without
/// the block comments taken out. A `/*` inside a Rust string (a glob such as
/// `records/*.rs`) must not hide the code after it, and a comment between the
/// words of a statement must not split it, so either reading may fire. A Rust
/// block comment that names a statement may therefore fire too: the safe side.
fn replacing_statements(source: &str) -> Vec<&'static str> {
    let readings = [code_of(source, false), code_of(source, true)];
    REPLACING_STATEMENTS
        .into_iter()
        .filter(|statement| readings.iter().any(|code| code.contains(statement)))
        .collect()
}

/// Whether a file is test code: the scan is about what the node runs.
fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with("_tests.rs") || name == "fixtures.rs" || name == "test_support.rs"
}

fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_scan_fires_on_every_planted_way_to_replace_a_row() {
    for planted in [
        r#"execute("INSERT OR REPLACE INTO identity_docs VALUES (1)", [])"#,
        r#"execute("insert or replace into identity_docs values (1)", [])"#,
        r#"execute("REPLACE INTO identity_docs VALUES (1)", [])"#,
        // Spaces, tabs and line breaks between the words.
        r#"execute("INSERT  OR   REPLACE INTO identity_docs VALUES (1)", [])"#,
        "execute(\"replace\tinto identity_docs values (1)\", [])",
        "execute(\"INSERT OR\n     REPLACE INTO identity_docs VALUES (1)\", [])",
        // A string line continuation (a backslash before the break) in the
        // source, as rustfmt leaves a long statement.
        r#"execute("INSERT OR \
                   REPLACE \
                   INTO identity_docs VALUES (1)", [])"#,
        r#"execute("UPDATE OR \
                   REPLACE identity_docs SET format = 1", [])"#,
        // The constraint form, in a table or a column definition.
        r#"execute("CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE)", [])"#,
        r#"execute("CREATE TABLE t (a BLOB, PRIMARY KEY (a) ON CONFLICT \
                   REPLACE)", [])"#,
        // SQL block comments between the words.
        r#"execute("INSERT OR/**/REPLACE/**/INTO identity_docs VALUES (1)", [])"#,
        r#"execute("INSERT /* the old row */ OR /* goes */ REPLACE INTO t VALUES (1)", [])"#,
        // A `/*` inside a string opens no comment for Rust: the statement after
        // a glob is still code, and an unterminated `/*` hides nothing.
        r#"let glob = "records/*.rs"; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        r#"execute("SELECT 1 /* OR REPLACE", [])"#,
    ] {
        assert!(!replacing_statements(planted).is_empty(), "{planted}");
    }
}

#[test]
fn the_scan_leaves_an_upsert_a_comment_and_an_escaped_backslash_alone() {
    for clean in [
        // A doc comment may name the statement.
        "/// never INSERT OR REPLACE here\nexecute(\"SELECT 1\")",
        r#"execute("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2", [])"#,
        r#"execute("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO \
                   UPDATE SET a = 2", [])"#,
        // A continuation joins the words it separates: this is "orreplace".
        r#"execute("SELECT 'or\
                   replace'", [])"#,
    ] {
        assert_eq!(replacing_statements(clean), Vec::<&str>::new(), "{clean}");
    }
}

#[test]
fn an_escaped_backslash_before_a_line_break_is_not_a_continuation() {
    // Two backslashes are one escaped backslash, so the break after them is a
    // plain break and is left alone.
    assert_eq!(
        without_continuations("a\\\\\nor replace"),
        "a\\\\\nor replace"
    );
    assert_eq!(without_continuations("a \\\n    b"), "a b");
}

#[test]
fn no_record_store_replaces_a_row_by_deleting_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/records");
    let mut sources = Vec::new();
    rust_sources(&root, &mut sources);
    let sources: Vec<PathBuf> = sources
        .into_iter()
        .filter(|path| !is_test_file(path))
        .collect();
    // The scan must have found the stores' own files, or it passes on nothing.
    assert!(
        sources
            .iter()
            .any(|path| path.ends_with("versioned.rs") || path.ends_with("identity_doc/sqlite.rs")),
        "{sources:?}"
    );
    for path in sources {
        let source = fs::read_to_string(&path).unwrap();
        assert_eq!(
            replacing_statements(&source),
            Vec::<&str>::new(),
            "{}",
            path.display()
        );
    }
}
