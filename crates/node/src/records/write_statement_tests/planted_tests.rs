// SPDX-License-Identifier: AGPL-3.0-only
//! The planted cases of the row-replacing scan: source text that must be found
//! to hold a replacing statement, and source text that must not. Together with
//! `KNOWN_LIMITS` (in `exhaustive_oracle_tests`) they are the regression net of
//! every step of the scan.

use super::statement_scan_tests::replacing_statements;

/// Source text that must be found to hold a replacing statement, with the
/// statement it must name. Every normalising step of the scan (comments,
/// continuations, quotes, joining) has a case here where the text it strips
/// sits inside a string.
pub(super) const PLANTED_REPLACING: &[(&str, &str)] = &[
    // The plain forms.
    (
        r#"execute("INSERT OR REPLACE INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("insert or replace into identity_docs values (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("REPLACE INTO identity_docs VALUES (1)", [])"#,
        "replace into",
    ),
    // Spaces, tabs and line breaks between the words.
    (
        r#"execute("INSERT  OR   REPLACE INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        "execute(\"replace\tinto identity_docs values (1)\", [])",
        "replace into",
    ),
    (
        "execute(\"INSERT OR\n     REPLACE INTO identity_docs VALUES (1)\", [])",
        "or replace",
    ),
    // A string line continuation (a backslash before the break) in the source,
    // as rustfmt leaves a long statement.
    (
        "execute(\"INSERT OR \\\n                   REPLACE \\\n                   INTO identity_docs VALUES (1)\", [])",
        "or replace",
    ),
    (
        "execute(\"UPDATE OR \\\n                   REPLACE identity_docs SET format = 1\", [])",
        "or replace",
    ),
    // The constraint form, in a table or a column definition.
    (
        r#"execute("CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE)", [])"#,
        "on conflict replace",
    ),
    (
        "execute(\"CREATE TABLE t (a BLOB, PRIMARY KEY (a) ON CONFLICT \\\n                   REPLACE)\", [])",
        "on conflict replace",
    ),
    // SQL block comments between the words.
    (
        r#"execute("INSERT OR/**/REPLACE/**/INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("INSERT /* the old row */ OR /* goes */ REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    // A `/*` inside a string opens no comment for Rust: the statement after a
    // glob is still code, and an unterminated `/*` hides nothing.
    (
        r#"let glob = "records/*.rs"; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (r#"execute("SELECT 1 /* OR REPLACE", [])"#, "or replace"),
    // PS-398: a `/*` in an earlier literal of the same call, then a comment
    // split inside the statement.
    (
        r#"run("records/*.rs", "UPDATE OR/**/REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("records/*.rs", "UPDATE OR /* x */ REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("x/*", "UPDATE OR/*", "*/REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("a /*", "INSERT OR REPLACE INTO t VALUES (1)", "*/ b")"#,
        "or replace",
    ),
    // PS-398: the statement built by `concat!`, `format!`, `join` or split over
    // several literals, with the cut inside or between the words.
    (
        r#"execute(concat!("INSERT OR ", "REPLACE INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(concat!("INSERT O", "R REPLACE INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(concat!("INSERT OR", "REPLACE INTO t"), [])"#,
        "replace into",
    ),
    (
        r#"execute(&format!("INSERT OR {} INTO t VALUES (1)", "REPLACE"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&format!("INSERT {verb} INTO t", verb = "OR REPLACE"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&format!("INSERT OR {kind} INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&["INSERT OR", "REPLACE INTO t"].join(" "), [])"#,
        "or replace",
    ),
    // PS-398: SQL `--` comments between the words, with the break written as an
    // escape or in the literal, and a raw or byte string.
    (
        r#"execute("INSERT OR -- the old row\n REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        "execute(\"INSERT OR -- the old row\n REPLACE INTO t VALUES (1)\", [])",
        "or replace",
    ),
    (
        r#"execute("ON CONFLICT --x
        REPLACE", [])"#,
        "on conflict replace",
    ),
    (
        r##"execute(r#"INSERT OR REPLACE INTO t"#, [])"##,
        "or replace",
    ),
    (r#"execute(b"INSERT OR REPLACE INTO t", [])"#, "or replace"),
    // PS-398: the stripped token inside a string. A `--` or a `/*` in a SQL
    // quote opens no comment; a `//` or a `/*` in a Rust string opens none.
    (
        r#"execute("SELECT '--' FROM t; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT '/*' FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT '*/'", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [--]; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [']; INSERT OR REPLACE INTO t VALUES ('x')", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT `--` FROM t; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT `/*` FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT `*/`", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [/*] FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT [*/]", [])"#,
        "or replace",
    ),
    (
        r#"let url = "http://example"; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"let open = "/*"; execute("INSERT OR REPLACE INTO t VALUES (1)", []); let close = "*/";"#,
        "or replace",
    ),
    (
        r##"let raw = r#"say "hi" // not a comment"#; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"##,
        "or replace",
    ),
    (
        r#"let quote = '"'; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"fn run<'a>(sql: &'a str) { execute("INSERT OR REPLACE INTO t VALUES (1)", []) }"#,
        "or replace",
    ),
    // PS-423: bare tokens inside `stringify!` are a string at run time, in any
    // of the three bracket kinds, alone or as part of a joined statement.
    (
        "execute(stringify!(INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify![REPLACE INTO t VALUES (1)], [])",
        "replace into",
    ),
    (
        "execute(stringify! { UPDATE OR REPLACE t SET a = 1 }, [])",
        "or replace",
    ),
    (
        "execute(concat!(stringify!(INSERT OR), \" REPLACE INTO t\"), [])",
        "or replace",
    ),
    (
        "execute(concat!(stringify!(INSERT OR), stringify!(REPLACE INTO t)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE)), [])",
        "on conflict replace",
    ),
    (
        "execute(std::stringify!(INSERT OR REPLACE INTO t), [])",
        "or replace",
    ),
    // PS-423 review: `stringify!` keeps the spacing of punctuation, so a minus
    // sign apart from the next one is no SQL comment, and neither is one with a
    // Rust comment between them.
    (
        "execute(stringify!(SELECT 1 - - 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(SELECT 1 -/**/- 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(SELECT 1 -\n- 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    // PS-423: a `{` that never closes is one placeholder, it does not swallow
    // what follows.
    (r#"execute("{ INSERT OR REPLACE INTO t", [])"#, "or replace"),
    // PS-428: a brace that a literal ends on is one placeholder for the run that
    // ends there, though the next literal makes an escaped `{{` of it.
    (
        r#"execute(concat!("REPL", "ACE{", "{x}"), [])"#,
        "replace into",
    ),
];

/// Source text that holds no replacing statement.
pub(super) const PLANTED_CLEAN: &[&str] = &[
    // A doc comment may name the statement.
    "/// never INSERT OR REPLACE here\nexecute(\"SELECT 1\")",
    // So may a nested block comment and a SQL `--` comment.
    "/* a /* b */ INSERT OR REPLACE INTO t */ execute(\"SELECT 1\")",
    r#"execute("SELECT 1 -- INSERT OR REPLACE INTO t", [])"#,
    r#"execute("SELECT 1 /* INSERT OR REPLACE INTO t */", [])"#,
    // Quoted data is not a statement.
    r#"execute("SELECT 'INSERT OR REPLACE INTO t'", [])"#,
    r#"execute("SELECT \"OR\" \"REPLACE\"", [])"#,
    r#"execute("SELECT [or replace] FROM t", [])"#,
    r#"execute("SELECT `or replace` FROM t", [])"#,
    r#"execute("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2", [])"#,
    "execute(\"INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO \\\n                   UPDATE SET a = 2\", [])",
    // A continuation joins the words it separates: this is "orreplace".
    "execute(\"SELECT 'or\\\n                   replace'\", [])",
    // One word is not two.
    r#"execute("INSERT INTO or_replace VALUES (1)", [])"#,
    r#"execute("SELECT replacement FROM t WHERE a = 1 OR b = 2", [])"#,
    // Two statements are not one.
    r#"execute("SELECT a OR", []); execute("REPLACE", [])"#,
    // An escaped brace is not a placeholder.
    r#"execute("SELECT '{{' FROM t WHERE a = 1 OR {{b}} = 2", [])"#,
    r#"execute("INSERT INTO t VALUES (1)", [])"#,
    // PS-423: bare tokens that are not a statement, a quoted one, and a
    // `stringify!` that is not closed over the next statement.
    "execute(stringify!(INSERT INTO t VALUES (1)), [])",
    "execute(stringify!(SELECT OR), []); execute(stringify!(REPLACE), [])",
    "execute(stringify!(SELECT '\"OR REPLACE\"'), [])",
    "let name = stringify!(INSERT OR -- REPLACE INTO t\n);",
    // Joint minus signs are the SQL comment the macro prints them as.
    "execute(stringify!(SELECT 1 --1; INSERT OR REPLACE INTO t VALUES (1)), [])",
    "execute(stringify!(SELECT a--b; INSERT OR REPLACE INTO t VALUES (1)), [])",
    "INSERT OR REPLACE INTO t",
];

#[test]
fn the_scan_fires_on_every_planted_way_to_replace_a_row() {
    for &(planted, statement) in PLANTED_REPLACING {
        let found = replacing_statements(planted).unwrap();
        assert!(found.contains(&statement), "{planted}: found {found:?}");
    }
}

#[test]
fn the_scan_leaves_an_upsert_a_comment_and_quoted_data_alone() {
    for &clean in PLANTED_CLEAN {
        assert_eq!(replacing_statements(clean), Ok(Vec::new()), "{clean}");
    }
}
