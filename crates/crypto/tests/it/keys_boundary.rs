// SPDX-License-Identifier: AGPL-3.0-only
//! The crate reaches libsignal only through the key adapter: no `.rs` file of
//! `src/` and `tests/` outside `src/keys/` names a libsignal crate, except the
//! exact files of [`LISTED`], and none makes the compiler read a file this
//! scan does not read.
//!
//! The crate names come from `tests/fixtures/libsignal_crates.txt`, a file
//! that is not Rust, through its one reader
//! (`tests/inventory/libsignal_crates.rs`, shared with the public inventory),
//! so this file names none of them. The list is exact in both directions: a
//! new hit and a listed file that no longer names libsignal both fail. A name matches as a whole word anywhere in the file, comments and
//! strings included, so no normalising step can hide a path. Text fixtures
//! (`*.rs.txt`) are not compiled and are not read. An `include!` or a `path`
//! attribute is read from the tokens, so a comment or a string that only
//! mentions one is no inclusion; its target must be one plain string that
//! names a scanned file, else the including file is a hit. A transitional
//! check: once the crate has no libsignal edge, the compiler refuses every
//! such name.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use syn::buffer::{Cursor, TokenBuffer};
use syn::ext::IdentExt as _;
use tempfile::TempDir;

use crate::keys_inputs::{InputError, files_below};
use crate::public_inventory::inventory::libsignal_crates::{
    contains_word, crate_names, is_identifier_byte,
};

/// The files outside the adapter that may still name libsignal: the decrypt
/// call and the floor tests of the session module, the AES-256-GCM sites and
/// two integration tests, which move with the adapter crate.
const LISTED: [&str; 8] = [
    "src/history/open.rs",
    "src/history/seal.rs",
    "src/history/vector_tests.rs",
    "src/local_protection/seal.rs",
    "src/session/decrypt.rs",
    "src/session/floor/tests.rs",
    "tests/it/history_header.rs",
    "tests/it/seed_typed_input.rs",
];

/// The adapter, which the scan leaves out.
const ADAPTER: &str = "src/keys/";

/// The macro that compiles another file in place.
const INCLUDE_MACRO: &str = "include";

/// The attribute key that points a module at another file.
const PATH_KEY: &str = "path";

/// Why the scan could not run.
#[derive(Debug)]
enum ScanError {
    /// A directory or file could not be read or is refused.
    Input(InputError),
    /// A file is not valid Rust tokens.
    Lex(String),
}

impl From<InputError> for ScanError {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The string of the one literal in `group`, if the group holds exactly one
/// plain string literal and nothing else.
fn only_string(group: Cursor<'_>) -> Option<String> {
    let (literal, rest) = group.literal()?;
    if !rest.eof() {
        return None;
    }
    syn::parse_str::<syn::LitStr>(&literal.to_string())
        .ok()
        .map(|string| string.value())
}

/// Every inclusion in the tokens at `cursor`, in groups too: the target of an
/// `include!` and of a `path = ".."` inside an attribute, or `None` for one
/// whose target is not a plain string, or a `path` inside an inline module
/// (which the compiler resolves below the module's own directory).
fn inclusions(mut cursor: Cursor<'_>, inline: bool, attribute: bool) -> Vec<Option<String>> {
    let mut found = Vec::new();
    while !cursor.eof() {
        if let Some((ident, next)) = cursor.ident() {
            let name = ident.unraw().to_string();
            let followed_by = |wanted: char| {
                next.punct()
                    .filter(|(punct, _)| punct.as_char() == wanted)
                    .map(|(_, after)| after)
            };
            if name == INCLUDE_MACRO
                && let Some(after) = followed_by('!')
            {
                found.push(
                    after
                        .any_group()
                        .and_then(|(inside, ..)| only_string(inside)),
                );
            } else if attribute
                && name == PATH_KEY
                && let Some(after) = followed_by('=')
            {
                let target = after.literal().and_then(|(literal, _)| {
                    syn::parse_str::<syn::LitStr>(&literal.to_string()).ok()
                });
                found.push(target.filter(|_| !inline).map(|string| string.value()));
            } else if name == "mod"
                && let Some((_, after_name)) = next.ident()
                && let Some((inside, _, _, rest)) = after_name.any_group()
            {
                found.extend(inclusions(inside, true, attribute));
                cursor = rest;
                continue;
            }
            cursor = next;
        } else if let Some((punct, next)) = cursor.punct() {
            let after = match next.punct() {
                Some((inner, after)) if inner.as_char() == '!' => after,
                _ => next,
            };
            if punct.as_char() == '#'
                && let Some((inside, _, _, rest)) = after.any_group()
            {
                found.extend(inclusions(inside, inline, true));
                cursor = rest;
            } else {
                cursor = next;
            }
        } else if let Some((inside, _, _, rest)) = cursor.any_group() {
            found.extend(inclusions(inside, inline, attribute));
            cursor = rest;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
    found
}

/// `target` read from the directory of `file`, as a path relative to the crate
/// root with `/`; `None` when it leaves the root or is absolute.
fn resolve(file: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = file.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(parts.join("/"))
}

/// Whether every inclusion of `text`, the file `file`, names a scanned file.
fn inclusions_resolve(
    file: &str,
    text: &str,
    scanned: &BTreeSet<String>,
) -> Result<bool, ScanError> {
    let tokens = text.parse().map_err(|_| ScanError::Lex(file.to_owned()))?;
    let buffer = TokenBuffer::new2(tokens);
    Ok(inclusions(buffer.begin(), false, false)
        .into_iter()
        .all(|target| {
            target
                .and_then(|target| resolve(file, &target))
                .is_some_and(|path| scanned.contains(&path))
        }))
}

/// Every `.rs` file of `src/` and `tests/` below `root` outside the adapter,
/// sorted. A missing directory, a link and a path that is not UTF-8 are
/// errors, never an empty list.
fn scanned_files(root: &Path) -> Result<Vec<String>, ScanError> {
    let mut files = files_below(root, &root.join("src"))?;
    files.extend(files_below(root, &root.join("tests"))?);
    // Exact case: a module file is `.rs`; another file reaches the build only
    // through an inclusion, which `inclusions_resolve` checks.
    files.retain(|file| {
        Path::new(file).extension().is_some_and(|ext| ext == "rs") && !file.starts_with(ADAPTER)
    });
    files.sort();
    Ok(files)
}

/// Every scanned file below `root` that names one of `names` or includes a
/// file the scan does not read, sorted.
fn hits(root: &Path, names: &[&str]) -> Result<Vec<String>, ScanError> {
    let files = scanned_files(root)?;
    let scanned: BTreeSet<String> = files.iter().cloned().collect();
    let mut found = Vec::new();
    for file in files {
        let path = root.join(&file);
        let text = fs::read_to_string(&path).map_err(|error| InputError::Io(path, error))?;
        let names_libsignal = names.iter().any(|name| contains_word(&text, name));
        if names_libsignal || !inclusions_resolve(&file, &text, &scanned)? {
            found.push(file);
        }
    }
    Ok(found)
}

#[test]
fn only_the_listed_files_outside_the_key_adapter_name_libsignal() {
    let found = hits(&crate_root(), &crate_names()).expect("the sources are readable");
    assert_eq!(found, LISTED, "files outside src/keys that name libsignal");
}

/// The fixture is a list of distinct identifiers, and every dependency of the
/// crate from the libsignal repositories is on it, so the list cannot lose a
/// crate the code can name.
#[test]
fn the_fixture_names_every_libsignal_dependency_of_the_crate() {
    let names = crate_names();
    assert_eq!(names.len(), 5, "{names:?}");
    let distinct: BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(distinct.len(), names.len(), "a name twice: {names:?}");
    assert!(
        names
            .iter()
            .all(|name| name.bytes().all(is_identifier_byte))
    );

    let read = |path: PathBuf| -> toml::Table {
        toml::from_str(&fs::read_to_string(path).expect("readable")).expect("toml")
    };
    let workspace = read(crate_root().join("../../Cargo.toml"));
    let shared = workspace["workspace"]["dependencies"]
        .as_table()
        .expect("workspace dependencies");
    let own = read(crate_root().join("Cargo.toml"));
    let from_signal: Vec<String> = ["dependencies", "dev-dependencies", "build-dependencies"]
        .iter()
        .filter_map(|table| own.get(*table).and_then(toml::Value::as_table))
        .flat_map(|table| table.keys())
        .filter(|name| {
            shared
                .get(*name)
                .and_then(|entry| entry.get("git"))
                .and_then(toml::Value::as_str)
                .is_some_and(|git| git.starts_with("https://github.com/signalapp/"))
        })
        .map(|name| name.replace('-', "_"))
        .collect();
    assert_eq!(from_signal.len(), 3, "{from_signal:?}");
    for name in &from_signal {
        assert!(
            names.contains(&name.as_str()),
            "{name} is not in the fixture"
        );
    }
}

// ---------------------------------------------------------------- controls

/// One name of the fixture, the one a planted line uses.
fn first_name() -> &'static str {
    crate_names()[0]
}

/// A tree with a clean `src/lib.rs` and `tests/it/main.rs`, each listed file
/// naming the first crate, and `extra` files written as given.
fn tree(extra: &[(String, String)]) -> TempDir {
    let directory = tempfile::tempdir().expect("temporary directory");
    let mut files: Vec<(String, String)> = vec![
        ("src/lib.rs".to_owned(), "//! The crate.\n".to_owned()),
        ("tests/it/main.rs".to_owned(), "//! The tests.\n".to_owned()),
        (
            format!("{ADAPTER}mod.rs"),
            format!("use {}::PublicKey;\n", first_name()),
        ),
    ];
    files.extend(
        LISTED
            .iter()
            .map(|file| ((*file).to_owned(), format!("use {}::X;\n", first_name()))),
    );
    files.extend_from_slice(extra);
    for (file, text) in files {
        let path = directory.path().join(file);
        fs::create_dir_all(path.parent().expect("a parent")).expect("directories");
        fs::write(path, text).expect("fixture file");
    }
    directory
}

fn hits_in(extra: &[(String, String)]) -> Vec<String> {
    let directory = tree(extra);
    hits(directory.path(), &crate_names()).expect("the fixture is readable")
}

/// The listed files plus `planted`, sorted.
fn listed_and(planted: &[(String, String)]) -> Vec<String> {
    let mut expected: Vec<String> = LISTED.iter().map(|file| (*file).to_owned()).collect();
    expected.extend(planted.iter().map(|(file, _)| file.clone()));
    expected.sort();
    expected
}

fn planted(file: &str, text: String) -> (String, String) {
    (file.to_owned(), text)
}

#[test]
fn the_unchanged_fixture_has_only_the_listed_hits() {
    assert_eq!(hits_in(&[]), LISTED);
}

#[test]
fn a_planted_libsignal_path_in_the_framing_is_a_hit() {
    let plant = [planted(
        "src/framing.rs",
        format!("use {}::CiphertextMessage;\n", first_name()),
    )];
    assert_eq!(hits_in(&plant), listed_and(&plant));
}

#[test]
fn every_crate_of_the_fixture_is_found_in_every_shape() {
    for name in crate_names() {
        let plant = [
            planted("src/a_use.rs", format!("use {name}::SessionRecord;\n")),
            planted("src/b_full_path.rs", format!("fn f() {{ {name}::f(); }}\n")),
            planted("src/c_leading_colons.rs", format!("use ::{name}::X;\n")),
            planted("src/d_rename.rs", format!("use {name} as sig;\n")),
            planted("src/e_extern.rs", format!("extern crate {name};\n")),
            planted("src/f_glob.rs", format!("use {name}::*;\n")),
            planted("src/g_nested.rs", format!("use {{std::fmt, {name}::K}};\n")),
            planted("src/h_raw.rs", format!("type T = r#{name}::R;\n")),
            planted(
                "src/i_doc.rs",
                format!("/// Wraps `{name}::R`.\npub struct S;\n"),
            ),
            planted("src/j_string.rs", format!("const C: &str = \"{name}\";\n")),
            planted("src/deep/er/k_nested_dir.rs", format!("use {name}::M;\n")),
            planted("tests/l_test.rs", format!("use {name}::T;\n")),
            planted("tests/it/m_module.rs", format!("use {name}::T;\n")),
        ];
        assert_eq!(hits_in(&plant), listed_and(&plant), "{name}");
    }
}

#[test]
fn a_text_fixture_is_not_read_and_its_rust_twin_is() {
    let text = format!("use {}::SessionRecord;\n", first_name());
    let twin = [planted("tests/it/case.rs", text.clone())];
    let only_text = [planted("tests/it/case.rs.txt", text)];
    assert_eq!(hits_in(&only_text), LISTED);
    assert_eq!(hits_in(&twin), listed_and(&twin));
}

#[test]
fn words_that_only_look_alike_are_no_hit() {
    let name = first_name();
    let clean = [
        planted("src/a_prose.rs", "//! A libsignal session.\n".to_owned()),
        planted(
            "src/b_longer_names.rs",
            format!("let {name}x = 1; let my_{name} = 2;\n"),
        ),
        planted(
            "src/c_data_include.rs",
            "const R: &str = include_str!(\"x.txt\");\n".to_owned(),
        ),
        planted(
            "src/d_field.rs",
            "struct P { path: u8 }\nfn f(p: P) -> u8 { p.path }\n".to_owned(),
        ),
        planted(
            "src/e_mention.rs",
            "// No include!(\"x.txt\") here.\nconst S: &str = \"#[path = \\\"y.txt\\\"]\";\n"
                .to_owned(),
        ),
    ];
    assert_eq!(hits_in(&clean), LISTED);
}

#[test]
fn an_inclusion_of_a_scanned_file_is_no_hit() {
    let clean = [
        planted("src/a.rs", "include!(\"b.rs\");\n".to_owned()),
        planted("src/b.rs", "fn b() {}\n".to_owned()),
        planted(
            "tests/it/c.rs",
            "#[path = \"../d/mod.rs\"]\nmod d;\n".to_owned(),
        ),
        planted("tests/d/mod.rs", "fn d() {}\n".to_owned()),
    ];
    assert_eq!(hits_in(&clean), LISTED);
}

#[test]
fn every_inclusion_of_a_file_the_scan_does_not_read_is_a_hit() {
    let name = first_name();
    let plant = [
        planted(
            "src/a_text.rs",
            "include!(\"../framing.rs.txt\");\n".to_owned(),
        ),
        planted("src/b_spaced.rs", "include ! ( \"x.txt\" );\n".to_owned()),
        planted(
            "src/c_qualified.rs",
            "std::include![\"x.txt\"];\n".to_owned(),
        ),
        planted(
            "src/d_computed.rs",
            "include!(concat!(\"x\", \".rs\"));\n".to_owned(),
        ),
        planted(
            "src/e_macro_body.rs",
            "macro_rules! m { ($f:expr) => { include!($f); } }\n".to_owned(),
        ),
        planted("src/f_path.rs", "#[path = \"x.txt\"]\nmod x;\n".to_owned()),
        planted(
            "src/g_path_spaced.rs",
            "# [ path = \"x.txt\" ]\nmod x;\n".to_owned(),
        ),
        planted(
            "src/h_cfg_attr.rs",
            "#[cfg_attr(test, path = \"x.txt\")]\nmod x;\n".to_owned(),
        ),
        planted(
            "src/i_adapter.rs",
            "#[path = \"keys/mod.rs\"]\nmod k;\n".to_owned(),
        ),
        planted("src/j_outside.rs", "include!(\"../../x.rs\");\n".to_owned()),
        planted("src/k_absolute.rs", "include!(\"/tmp/x.rs\");\n".to_owned()),
        planted(
            "src/l_inline.rs",
            "mod outer {\n#[path = \"m_target.rs\"]\nmod inner;\n}\n".to_owned(),
        ),
        planted("src/m_target.rs", "fn m() {}\n".to_owned()),
        planted("src/n_inner_attr.rs", "#![path = \"x.txt\"]\n".to_owned()),
        planted(
            "src/o_missing.rs",
            "include!(\"no_such_file.rs\");\n".to_owned(),
        ),
        planted("tests/framing.rs.txt", format!("use {name}::X;\n")),
    ];
    let hit: Vec<(String, String)> = plant
        .iter()
        .filter(|(file, _)| file != "src/m_target.rs" && file != "tests/framing.rs.txt")
        .cloned()
        .collect();
    assert_eq!(hits_in(&plant), listed_and(&hit));
}

#[test]
fn a_listed_file_that_names_no_libsignal_breaks_the_exact_list() {
    let directory = tree(&[]);
    fs::write(
        directory.path().join("src/session/decrypt.rs"),
        "//! Decrypts.\n",
    )
    .expect("fixture file");
    let found = hits(directory.path(), &crate_names()).expect("readable");
    assert_ne!(found, LISTED, "a stale entry of the list is seen");
    assert!(!found.contains(&"src/session/decrypt.rs".to_owned()));
    assert_eq!(found.len(), LISTED.len() - 1);
}

#[test]
fn the_adapter_is_not_scanned_but_a_file_beside_it_is() {
    let name = first_name();
    let plant = [planted("src/keys.rs", format!("use {name}::X;\n"))];
    let adapter = [planted(
        "src/keys/deep/inner.rs",
        format!("use {name}::X;\n"),
    )];
    assert_eq!(hits_in(&adapter), LISTED);
    assert_eq!(hits_in(&plant), listed_and(&plant));
}

#[test]
fn missing_inputs_and_unreadable_files_are_errors_not_a_pass() {
    let names = crate_names();
    let empty = tempfile::tempdir().expect("temporary directory");
    assert!(hits(empty.path(), &names).is_err(), "no src/ and no tests/");

    let only_src = tempfile::tempdir().expect("temporary directory");
    fs::create_dir_all(only_src.path().join("src")).expect("directories");
    assert!(hits(only_src.path(), &names).is_err(), "no tests/");

    let directory = tree(&[]);
    fs::write(directory.path().join("src/not_utf8.rs"), [0xff, 0xfe, 0x00]).expect("fixture");
    assert!(hits(directory.path(), &names).is_err(), "not UTF-8");

    let unlexed = tree(&[planted("src/broken.rs", "fn f() { \"open\n".to_owned())]);
    assert!(matches!(
        hits(unlexed.path(), &names),
        Err(ScanError::Lex(file)) if file == "src/broken.rs"
    ));
}

#[test]
fn a_link_in_a_scanned_tree_is_an_error() {
    let directory = tree(&[]);
    let outside = directory.path().join("outside.rs");
    fs::write(&outside, format!("use {}::X;\n", first_name())).expect("fixture file");
    std::os::unix::fs::symlink(&outside, directory.path().join("tests/linked.rs"))
        .expect("symlink");
    assert!(matches!(
        hits(directory.path(), &crate_names()),
        Err(ScanError::Input(InputError::Symlink(_)))
    ));
}
