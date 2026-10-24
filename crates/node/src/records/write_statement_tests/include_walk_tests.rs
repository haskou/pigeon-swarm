// SPDX-License-Identifier: AGPL-3.0-only
//! The include walk of the row-replacing scan: `include_str!`, `include_bytes!`
//! and `include!` are followed. The path is resolved from the file that holds
//! the call; a path that is not one literal, that does not exist, or that leaves
//! the crate is an error, and the file is scanned (as SQL text, or as Rust for
//! `include!`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::rust_lexer_tests::{Token, lex};
use super::scan_error_tests::ScanError;
use super::statement_scan_tests::{add_statements, statements_in_tokens};
use super::test_support::{ScratchCrate, sorted};

/// What a file pulls in at compile time.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Inclusion {
    /// `include_str!` or `include_bytes!`: the file is data, read as SQL text.
    Data(String),
    /// `include!`: the file is Rust, scanned like the one that includes it.
    Rust(String),
}

/// The files that `tokens` include. The argument must be one string literal:
/// `include_str!(concat!(...))` is a path nobody evaluated, so it is an error.
fn inclusions(tokens: &[Token]) -> Result<Vec<Inclusion>, ScanError> {
    let mut found = Vec::new();
    for at in 0..tokens.len() {
        let [
            Token::Word(name),
            Token::Punct('!'),
            Token::Punct('(' | '[' | '{'),
            argument @ ..,
        ] = &tokens[at..]
        else {
            continue;
        };
        let make: fn(String) -> Inclusion = match name.as_str() {
            "include_str" | "include_bytes" => Inclusion::Data,
            "include" => Inclusion::Rust,
            _ => continue,
        };
        match argument {
            [Token::Text(path), Token::Punct(')' | ']' | '}' | ','), ..] => {
                found.push(make(path.clone()));
            }
            _ => return Err(ScanError::IncludePathNotALiteral),
        }
    }
    Ok(found)
}

/// How many `include!` files may include each other.
const MAX_INCLUDE_DEPTH: usize = 8;

/// The file `path`, as `from` (the file that holds the call) names it, once
/// every `..` and link is resolved. It must exist and lie inside `crate_root`.
fn included_file(from: &Path, path: &str, crate_root: &Path) -> Result<PathBuf, ScanError> {
    let directory = from.parent().unwrap_or(crate_root);
    let resolved = fs::canonicalize(directory.join(path))
        .map_err(|_| ScanError::IncludedFileUnreadable(path.to_owned()))?;
    if resolved.starts_with(crate_root) {
        Ok(resolved)
    } else {
        Err(ScanError::IncludedFileOutsideCrate(path.to_owned()))
    }
}

/// What a walk through the files that include each other has seen. A file is
/// read once per way it is read (as Rust or as SQL text): a file that many
/// others include, or a diamond of them, is not read again for each path that
/// reaches it, so the walk is linear in the number of files (PS-428).
struct Walk<'a> {
    crate_root: &'a Path,
    found: Vec<&'static str>,
    /// The `include!` files being scanned, outermost first: a file that includes
    /// one of them again is a loop.
    active: Vec<PathBuf>,
    /// Every file read so far, and whether it was read as Rust.
    done: HashSet<(PathBuf, bool)>,
    /// How many files were read.
    reads: usize,
}

impl<'a> Walk<'a> {
    fn new(crate_root: &'a Path) -> Self {
        Self {
            crate_root,
            found: Vec::new(),
            active: Vec::new(),
            done: HashSet::new(),
            reads: 0,
        }
    }

    fn add(&mut self, statements: impl IntoIterator<Item = &'static str>) {
        for statement in statements {
            if !self.found.contains(&statement) {
                self.found.push(statement);
            }
        }
    }

    /// Adds every replacing statement in the SQL file at `file`, named `name`
    /// where it is included.
    fn scan_data_file(&mut self, file: &Path, name: String) -> Result<(), ScanError> {
        if !self.done.insert((file.to_path_buf(), false)) {
            return Ok(());
        }
        self.reads += 1;
        let text = fs::read_to_string(file).map_err(|_| ScanError::IncludedFileUnreadable(name))?;
        let mut found = std::mem::take(&mut self.found);
        add_statements(&text, false, &mut found);
        self.found = found;
        Ok(())
    }

    /// Adds every replacing statement in the Rust file at `path` (a canonical
    /// path inside the canonical crate root) and in the files it includes.
    fn scan_rust_file(&mut self, path: &Path) -> Result<(), ScanError> {
        if self.active.len() > MAX_INCLUDE_DEPTH || self.active.iter().any(|file| file == path) {
            return Err(ScanError::IncludeTooDeep);
        }
        if !self.done.insert((path.to_path_buf(), true)) {
            return Ok(());
        }
        self.reads += 1;
        let source = fs::read_to_string(path)
            .map_err(|_| ScanError::IncludedFileUnreadable(path.display().to_string()))?;
        let tokens = lex(&source)?;
        self.add(statements_in_tokens(&tokens));
        self.active.push(path.to_path_buf());
        for inclusion in inclusions(&tokens)? {
            match inclusion {
                Inclusion::Data(name) => {
                    let file = included_file(path, &name, self.crate_root)?;
                    self.scan_data_file(&file, name)?;
                }
                Inclusion::Rust(name) => {
                    let file = included_file(path, &name, self.crate_root)?;
                    self.scan_rust_file(&file)?;
                }
            }
        }
        self.active.pop();
        Ok(())
    }
}

/// The replacing statements in the Rust file at `path` and in what it includes.
pub(super) fn replacing_statements_of_file(
    path: &Path,
    crate_root: &Path,
) -> Result<Vec<&'static str>, ScanError> {
    let root = fs::canonicalize(crate_root)
        .map_err(|_| ScanError::IncludedFileUnreadable(crate_root.display().to_string()))?;
    let file = fs::canonicalize(path)
        .map_err(|_| ScanError::IncludedFileUnreadable(path.display().to_string()))?;
    let mut walk = Walk::new(&root);
    walk.scan_rust_file(&file)?;
    Ok(walk.found)
}

#[test]
fn an_included_sql_file_is_scanned_as_sql() {
    let scratch = ScratchCrate::new("include-sql");
    scratch.write(
        "src/store.rs",
        r#"fn run() { batch(include_str!("store.sql")); }"#,
    );
    for (sql, expected) in [
        (
            "INSERT OR REPLACE INTO t VALUES (1);",
            vec!["or replace", "replace into"],
        ),
        (
            "insert or\n  replace into t values (1);",
            vec!["or replace", "replace into"],
        ),
        ("REPLACE INTO t VALUES (1);", vec!["replace into"]),
        (
            "INSERT OR /* x */ REPLACE INTO t VALUES (1);",
            vec!["or replace", "replace into"],
        ),
        (
            "CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE);",
            vec!["on conflict replace"],
        ),
        // A brace in a SQL file is no placeholder and hides nothing.
        (
            "{ INSERT OR REPLACE INTO t VALUES (1);",
            vec!["or replace", "replace into"],
        ),
        // Comments and quotes are read as SQLite reads them.
        ("-- INSERT OR REPLACE INTO t\nSELECT 1;", Vec::new()),
        ("/* INSERT OR REPLACE INTO t */ SELECT 1;", Vec::new()),
        ("SELECT 'INSERT OR REPLACE INTO t';", Vec::new()),
        (
            "INSERT INTO t VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2;",
            Vec::new(),
        ),
    ] {
        scratch.write("src/store.sql", sql);
        assert_eq!(sorted(scratch.scan("src/store.rs")), Ok(expected), "{sql}");
    }
}

#[test]
fn includes_are_followed_from_the_file_that_holds_them() {
    let scratch = ScratchCrate::new("include-follow");
    scratch.write("src/data/query.sql", "REPLACE INTO t VALUES (1);");
    scratch.write(
        "src/data/query.rs",
        r#"fn q() { batch(include_str!("query.sql")); }"#,
    );
    scratch.write("src/plain.rs", "fn q() {}");
    // `include_bytes!` holds the same bytes, `..` stays inside the crate, and
    // `include!` pulls in Rust, whose own includes are relative to it.
    for (source, expected) in [
        (
            r#"fn q() { batch(include_bytes!("data/query.sql")); }"#,
            vec!["replace into"],
        ),
        (
            r#"fn q() { batch(include_str!("../src/data/query.sql")); }"#,
            vec!["replace into"],
        ),
        (r#"include!("data/query.rs");"#, vec!["replace into"]),
        (
            r#"fn q() { batch(std::include_str!("data/query.sql")); }"#,
            vec!["replace into"],
        ),
        (r#"include!("plain.rs");"#, Vec::new()),
        (
            r#"fn q() { batch(include_str!{"data/query.sql"}); }"#,
            vec!["replace into"],
        ),
    ] {
        scratch.write("src/m.rs", source);
        assert_eq!(scratch.scan("src/m.rs"), Ok(expected), "{source}");
    }
}

#[test]
fn an_include_the_scan_cannot_resolve_is_an_error() {
    let scratch = ScratchCrate::new("include-error");
    scratch.write("src/store.sql", "SELECT 1;");
    for (source, expected) in [
        (
            r#"batch(include_str!("missing.sql"));"#,
            ScanError::IncludedFileUnreadable("missing.sql".to_owned()),
        ),
        (
            r#"batch(include!("missing.rs"));"#,
            ScanError::IncludedFileUnreadable("missing.rs".to_owned()),
        ),
        (
            r#"batch(include_str!(concat!("store", ".sql")));"#,
            ScanError::IncludePathNotALiteral,
        ),
        (
            r#"batch(include_str!(env!("SQL")));"#,
            ScanError::IncludePathNotALiteral,
        ),
        (r"batch(include_str!());", ScanError::IncludePathNotALiteral),
        (
            r"batch(include_bytes!(SQL_PATH));",
            ScanError::IncludePathNotALiteral,
        ),
    ] {
        scratch.write("src/m.rs", source);
        assert_eq!(scratch.scan("src/m.rs"), Err(expected), "{source}");
    }
}

#[test]
fn an_include_that_leaves_the_crate_is_refused() {
    let scratch = ScratchCrate::new("include-inside");
    let outside = ScratchCrate::new("include-outside");
    outside.write("elsewhere.sql", "INSERT OR REPLACE INTO t VALUES (1);");
    let outside_name = outside
        .root
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let escape = format!("../../{outside_name}/elsewhere.sql");
    let absolute = outside.root.join("elsewhere.sql").display().to_string();
    scratch.write("src/m.rs", &format!("batch(include_str!({escape:?}));"));
    assert_eq!(
        scratch.scan("src/m.rs"),
        Err(ScanError::IncludedFileOutsideCrate(escape))
    );
    scratch.write("src/m.rs", &format!("batch(include_str!({absolute:?}));"));
    assert_eq!(
        scratch.scan("src/m.rs"),
        Err(ScanError::IncludedFileOutsideCrate(absolute))
    );
    // A link inside the crate that points out of it is outside too. `soft_link`
    // is deprecated for the per-platform calls, which only `pigeon-platform` may
    // name; the tests run on Linux.
    #[allow(deprecated)]
    fs::soft_link(
        outside.root.join("elsewhere.sql"),
        scratch.root.join("src/link.sql"),
    )
    .unwrap();
    scratch.write("src/m.rs", r#"batch(include_str!("link.sql"));"#);
    assert_eq!(
        scratch.scan("src/m.rs"),
        Err(ScanError::IncludedFileOutsideCrate("link.sql".to_owned()))
    );
}

#[test]
fn files_that_include_each_other_without_end_are_an_error() {
    let scratch = ScratchCrate::new("include-loop");
    scratch.write("src/a.rs", r#"include!("b.rs");"#);
    scratch.write("src/b.rs", r#"include!("a.rs");"#);
    assert_eq!(scratch.scan("src/a.rs"), Err(ScanError::IncludeTooDeep));
}

/// A crate of `levels` layers of `width` files each: every file of a layer
/// includes every file of the next one, and the last layer includes SQL text.
fn crate_of_layers(scratch: &ScratchCrate, levels: usize, width: usize) -> PathBuf {
    scratch.write("src/bottom.sql", "REPLACE INTO t VALUES (1);");
    for level in 0..levels {
        for file in 0..width {
            let includes: String = if level + 1 == levels {
                "fn q() { batch(include_str!(\"bottom.sql\")); }".to_owned()
            } else {
                (0..width)
                    .map(|next| format!("include!(\"layer{}_{next}.rs\");", level + 1))
                    .collect::<Vec<String>>()
                    .concat()
            };
            scratch.write(&format!("src/layer{level}_{file}.rs"), &includes);
        }
    }
    scratch.root.join("src/layer0_0.rs")
}

#[test]
fn a_wide_fan_of_includes_reads_each_file_once() {
    // Without the visited set this is 10 to the power 6 reads.
    let scratch = ScratchCrate::new("include-fan");
    let (levels, width) = (7, 10);
    let top = crate_of_layers(&scratch, levels, width);
    let root = fs::canonicalize(&scratch.root).unwrap();
    let mut walk = Walk::new(&root);
    walk.scan_rust_file(&fs::canonicalize(top).unwrap())
        .unwrap();
    assert_eq!(walk.found, ["replace into"]);
    // The layers, minus the files of layer 0 that nothing includes but the top,
    // plus the one SQL file.
    assert_eq!(walk.reads, (levels - 1) * width + 1 + 1);
}

#[test]
fn one_file_included_thousands_of_times_is_read_once() {
    let scratch = ScratchCrate::new("include-repeat");
    scratch.write("src/shared.sql", "SELECT 1;");
    scratch.write("src/shared.rs", "fn q() {}");
    let calls = r#"include!("shared.rs"); batch(include_str!("shared.sql")); "#.repeat(5000);
    let top = scratch.write("src/top.rs", &calls);
    let root = fs::canonicalize(&scratch.root).unwrap();
    let mut walk = Walk::new(&root);
    walk.scan_rust_file(&fs::canonicalize(top).unwrap())
        .unwrap();
    assert_eq!(walk.reads, 3);
}

#[test]
fn a_file_read_as_sql_and_as_rust_is_scanned_both_ways() {
    let scratch = ScratchCrate::new("include-both-ways");
    scratch.write(
        "src/both.rs",
        r#"fn q() { execute("REPLACE INTO t VALUES (1)", []) }"#,
    );
    scratch.write(
        "src/m.rs",
        r#"include!("both.rs"); batch(include_str!("both.rs"));"#,
    );
    assert_eq!(scratch.scan("src/m.rs"), Ok(vec!["replace into"]));
    let root = fs::canonicalize(&scratch.root).unwrap();
    let mut walk = Walk::new(&root);
    walk.scan_rust_file(&fs::canonicalize(scratch.root.join("src/m.rs")).unwrap())
        .unwrap();
    assert_eq!(walk.reads, 3);
}
