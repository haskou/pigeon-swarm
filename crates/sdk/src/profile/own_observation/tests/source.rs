// SPDX-License-Identifier: AGPL-3.0-only
//! Source rules of the own-device notice (ADR 0027 sections 2.2 to 2.4; card
//! PS-804, reviews SL-PS803-r4 C2-A and SL-PS804 M1 to M3), and the reader
//! they share.
//!
//! Why a source scan and not the compiler (guide "Mechanism first"): these
//! rules say that a function calls one thing **before** another (a fetch of
//! the own `DeviceList` is observed before it is verified; a send is preceded
//! by the removed-state refusal) or that one function is the only caller of
//! another. Visibility, a witness type and trybuild hold who may build an
//! item, not the order of calls inside the callers, and the transport
//! (`DirectoryClient`, the node ports) is public API whose signatures this
//! card may not change. What a type can hold is held by types:
//! `ObservedTransition` and the `OfferedListing` witness (trybuild), the
//! writers that take a transition (trybuild).
//!
//! The reader is product code only: line comments and every item under
//! `#[cfg(test)]` are dropped, and whitespace is collapsed so that a call split
//! over lines reads as one. Each rule is a function over `(path, code)` pairs
//! with planted fixtures that prove it fires.

use std::path::{Path, PathBuf};

/// One product file: its path below `src/`, with `/`, and its code.
pub(super) type SourceFile = (String, String);

fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// Every product file of the crate, read through [`product_code`]. Test files
/// (`tests/` directories, `*tests.rs`) are left out: test code may call
/// anything.
pub(super) fn source_files() -> Vec<SourceFile> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    rust_files(&root, &mut paths);
    let mut files: Vec<SourceFile> = paths
        .into_iter()
        .filter_map(|path| {
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let is_test = relative.contains("/tests/")
                || relative.starts_with("tests/")
                || relative.ends_with("tests.rs");
            (!is_test).then(|| {
                let text = std::fs::read_to_string(&path).unwrap();
                (relative, product_code(&text))
            })
        })
        .collect();
    files.sort();
    files
}

/// The product code of `source`: line comments dropped, every item under
/// `#[cfg(test)]` dropped, whitespace collapsed (one space is kept only between
/// two identifier characters).
pub(super) fn product_code(source: &str) -> String {
    let without_comments: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    without_test_items(&collapsed(&without_comments))
}

fn is_identifier(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn collapsed(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut pending_space = false;
    for character in code.chars() {
        if character.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space
            && out.chars().last().is_some_and(is_identifier)
            && is_identifier(character)
        {
            out.push(' ');
        }
        pending_space = false;
        out.push(character);
    }
    out
}

/// The index just past the item that starts at `start`: its brace block when
/// it has one before a `;` at depth zero, else its `;`.
fn item_end(code: &str, start: usize) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0_i32;
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b';' if depth == 0 => return index + 1,
            b'{' if depth == 0 => return block_end(code, index),
            b'"' => index = string_end(code, index),
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// The index of the closing quote of the string literal opened at `open`.
fn string_end(code: &str, open: usize) -> usize {
    let bytes = code.as_bytes();
    let mut index = open + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 1,
            b'"' => return index,
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// The index just past the brace that closes the one at `open`; strings and
/// `'{'` / `'}'` character literals are skipped.
fn block_end(code: &str, open: usize) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0_i32;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => index = string_end(code, index),
            b'\'' if index + 2 < bytes.len() && bytes[index + 2] == b'\'' => index += 2,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

fn without_test_items(code: &str) -> String {
    const MARKER: &str = "#[cfg(test)]";
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(found) = rest.find(MARKER) {
        out.push_str(&rest[..found]);
        let after = &rest[found + MARKER.len()..];
        rest = &after[item_end(after, 0)..];
    }
    out.push_str(rest);
    out
}

/// One function of a file: its name, where its `fn` keyword starts and the
/// byte range of its body.
pub(super) struct Function {
    pub(super) name: String,
    pub(super) start: usize,
    pub(super) body: std::ops::Range<usize>,
}

/// Every function with a body in `code` (methods and nested functions too).
pub(super) fn functions(code: &str) -> Vec<Function> {
    let mut found = Vec::new();
    let mut search = 0;
    while let Some(offset) = code[search..].find("fn ") {
        let start = search + offset;
        search = start + 3;
        let starts_a_word = !code[..start].chars().last().is_some_and(is_identifier);
        if !starts_a_word {
            continue;
        }
        let name: String = code[start + 3..]
            .chars()
            .take_while(|character| is_identifier(*character))
            .collect();
        if name.is_empty() {
            continue;
        }
        let end = item_end(code, start);
        if let Some(open) = code[start..end].find('{') {
            found.push(Function {
                name,
                start,
                body: start + open..end,
            });
        }
    }
    found
}

/// The innermost function whose body holds `offset`.
pub(super) fn enclosing(functions: &[Function], offset: usize) -> Option<&Function> {
    functions
        .iter()
        .filter(|function| function.body.contains(&offset))
        .max_by_key(|function| function.body.start)
}

/// The innermost function whose signature or body holds `offset`.
pub(super) fn enclosing_item(functions: &[Function], offset: usize) -> Option<&Function> {
    functions
        .iter()
        .filter(|function| (function.start..function.body.end).contains(&offset))
        .max_by_key(|function| function.start)
}

/// The call sites of `method` in `code`: the offset of the call and the text
/// of its arguments. A definition (`fn method(`) and a longer name ending in
/// `method` are not calls.
pub(super) fn calls<'code>(code: &'code str, method: &str) -> Vec<(usize, &'code str)> {
    let needle = format!("{method}(");
    let mut sites = Vec::new();
    let mut search = 0;
    while let Some(offset) = code[search..].find(&needle) {
        let at = search + offset;
        search = at + needle.len();
        let before = &code[..at];
        let is_definition = before.ends_with("fn ");
        let is_longer_name = !method.starts_with('.')
            && !method.contains("::")
            && before.chars().last().is_some_and(is_identifier);
        if is_definition || is_longer_name {
            continue;
        }
        let open = at + needle.len() - 1;
        let close = arguments_end(code, open);
        sites.push((at, &code[open + 1..close]));
    }
    sites
}

/// The index of the parenthesis that closes the one at `open`.
fn arguments_end(code: &str, open: usize) -> usize {
    let bytes = code.as_bytes();
    let mut depth = 0_i32;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => index = string_end(code, index),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// The number of top-level arguments in `arguments`.
pub(super) fn arity(arguments: &str) -> usize {
    if arguments.is_empty() {
        return 0;
    }
    let mut depth = 0_i32;
    let mut count = 1;
    for character in arguments.chars() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    // A trailing comma (`f(a, b,)`) adds no argument.
    if arguments.ends_with(',') {
        count -= 1;
    }
    count
}

/// The code of `path` among `files`.
pub(super) fn code_of<'files>(files: &'files [SourceFile], path: &str) -> &'files str {
    &files
        .iter()
        .find(|(name, _)| name == path)
        .unwrap_or_else(|| panic!("{path} is a product file"))
        .1
}

/// The body of the function `name` in `code`.
pub(super) fn body_of<'code>(code: &'code str, name: &str) -> &'code str {
    let function = functions(code)
        .into_iter()
        .find(|function| function.name == name)
        .unwrap_or_else(|| panic!("fn {name} exists"));
    &code[function.body]
}

// ---- The reader itself ----

#[test]
fn the_reader_drops_comments_and_test_items_and_joins_split_calls() {
    let code = product_code(
        "fn kept() {\n    directory\n        .fetch_record(\n            RecordKind::DeviceList,\n            id,\n        );\n}\n// fn commented() { x.fetch_record(RecordKind::DeviceList, id); }\n#[cfg(test)]\nmod tests {\n    fn hidden() { x.fetch_record(RecordKind::DeviceList, id); }\n}\n#[cfg(test)]\nfn also_hidden(x: [u8; 2]) { }\nfn after() { let s = \"{\"; }\n",
    );

    assert_eq!(calls(&code, ".fetch_record").len(), 1);
    let names: Vec<String> = functions(&code)
        .into_iter()
        .map(|function| function.name)
        .collect();
    assert_eq!(names, vec!["kept".to_owned(), "after".to_owned()]);
}

#[test]
fn a_comment_marker_inside_a_string_does_not_hide_the_code_after_it() {
    let code = product_code("fn f() { let url = \"http://node\"; x.publish_bundle(b); }");

    assert_eq!(calls(&code, ".publish_bundle").len(), 1);
}

#[test]
fn arity_counts_top_level_arguments_only() {
    assert_eq!(arity(""), 0);
    assert_eq!(arity("a,f(b,c),[d,e]"), 3);
    assert_eq!(arity("a,b,c,d,"), 4);
}

// ---- SL-PS803-r4 C2-A: who calls `observe_verified` and `observe_received` ----

#[test]
fn observe_verified_is_called_by_the_keep_and_by_no_other_product_file() {
    let callers: Vec<String> = source_files()
        .into_iter()
        .filter(|(_, code)| code.contains("observe_verified"))
        .map(|(path, _)| path)
        .collect();

    assert_eq!(callers, vec!["profile/own_observation.rs".to_owned()]);
}

#[test]
fn the_one_observe_verified_call_sits_in_the_keep_function() {
    let files = source_files();
    let code = code_of(&files, "profile/own_observation.rs");
    let sites = calls(code, "ObservedTransition::observe_verified");
    let functions = functions(code);

    assert_eq!(sites.len(), 1);
    assert_eq!(
        enclosing(&functions, sites[0].0).unwrap().name,
        "observe_kept"
    );
}

#[test]
fn received_bytes_are_observed_with_observe_received_only() {
    let files = source_files();
    let callers: Vec<&str> = files
        .iter()
        .filter(|(_, code)| code.contains("observe_received("))
        .map(|(path, _)| path.as_str())
        .collect();
    let code = code_of(&files, "profile/own_observation.rs");
    let sites = calls(code, "ObservedTransition::observe_received");
    let functions = functions(code);

    assert_eq!(callers, vec!["profile/own_observation.rs"]);
    assert_eq!(sites.len(), 1);
    assert_eq!(
        enclosing(&functions, sites[0].0).unwrap().name,
        "observe_received_own_list_in"
    );
}
