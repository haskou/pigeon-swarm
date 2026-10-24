// SPDX-License-Identifier: AGPL-3.0-only
//! The module declarations of the row-replacing scan: the `mod <name>;` items
//! of a Rust source, each with the attributes that decide where its file is
//! and whether it is test code (`#[cfg(test)]`, `#[path = "..."]`), and the
//! inline modules around it.

use super::rust_lexer_tests::{Token, lex};
use super::scan_error_tests::ScanError;

/// A `mod <name>;` declaration: a module that lives in a file.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ModuleDeclaration {
    pub(super) name: String,
    /// The `#[path = "..."]` attribute, if the declaration has one.
    pub(super) path: Option<String>,
    /// The names of the inline modules around it, outermost first.
    pub(super) inline_modules: Vec<String>,
    /// Whether the declaration, or an inline module around it, has exactly
    /// `#[cfg(test)]`. `all(test, ..)`, `any(test, ..)` and `not(test)` do not
    /// count: only a bare `cfg(test)` keeps the module out of every non-test
    /// build.
    pub(super) under_cfg_test: bool,
}

/// The index of the opener that matches the closer at `tokens[closer]`.
fn matching_opener(tokens: &[Token], closer: usize) -> Option<usize> {
    let (open, close) = match tokens[closer] {
        Token::Punct(')') => ('(', ')'),
        Token::Punct(']') => ('[', ']'),
        _ => return None,
    };
    let mut depth = 0_usize;
    for at in (0..=closer).rev() {
        if tokens[at] == Token::Punct(close) {
            depth += 1;
        } else if tokens[at] == Token::Punct(open) {
            depth -= 1;
            if depth == 0 {
                return Some(at);
            }
        }
    }
    None
}

/// The inside of each attribute right before an item, nearest first. `before`
/// is the tokens before the item, ending with its visibility (`pub`,
/// `pub(crate)`, `pub(in crate::records)` or none).
fn attributes_before(before: &[Token]) -> Vec<&[Token]> {
    let mut end = before.len();
    if end > 0 && before[end - 1] == Token::Punct(')') {
        end = matching_opener(before, end - 1).unwrap_or(0);
    }
    if end > 0 && before[end - 1] == Token::Word("pub".to_owned()) {
        end -= 1;
    }
    let mut attributes = Vec::new();
    while end > 0 && before[end - 1] == Token::Punct(']') {
        let Some(open) = matching_opener(before, end - 1) else {
            break;
        };
        if open == 0 || before[open - 1] != Token::Punct('#') {
            break;
        }
        attributes.push(&before[open + 1..end - 1]);
        end = open - 1;
    }
    attributes
}

/// Whether `attributes` include exactly `#[cfg(test)]`.
fn has_cfg_test(attributes: &[&[Token]]) -> bool {
    let cfg_test = [
        Token::Word("cfg".to_owned()),
        Token::Punct('('),
        Token::Word("test".to_owned()),
        Token::Punct(')'),
    ];
    attributes.iter().any(|attribute| *attribute == cfg_test)
}

/// The file named by the `#[path = "..."]` attribute among `attributes`, `None`
/// without one. A `cfg_attr` that mentions `path`, or two `path` attributes,
/// name a file the scan cannot know, and are an error.
fn path_attribute(attributes: &[&[Token]], module: &str) -> Result<Option<String>, ScanError> {
    let path_word = Token::Word("path".to_owned());
    let cfg_attr = Token::Word("cfg_attr".to_owned());
    let mut found = None;
    for attribute in attributes {
        match attribute {
            [word, Token::Punct('='), Token::Text(path)] if *word == path_word => {
                if found.replace(path.clone()).is_some() {
                    return Err(ScanError::PathAttributeNotModelled(module.to_owned()));
                }
            }
            [word, ..] if *word == cfg_attr && attribute.contains(&path_word) => {
                return Err(ScanError::PathAttributeNotModelled(module.to_owned()));
            }
            _ => {}
        }
    }
    Ok(found)
}

/// An inline module whose `{` is still open while the declarations are read.
struct OpenModule {
    name: String,
    /// The brace depth inside its body.
    depth: usize,
    under_cfg_test: bool,
}

/// Every `mod <name>;` declaration of the Rust `source`, in order. An inline
/// `mod <name> { }` is no declaration of a file, but its name and attribute
/// belong to the declarations inside it.
pub(super) fn module_declarations(source: &str) -> Result<Vec<ModuleDeclaration>, ScanError> {
    let tokens = lex(source)?;
    let mut declarations = Vec::new();
    let mut open_modules: Vec<OpenModule> = Vec::new();
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('{') => depth += 1,
            Token::Punct('}') => {
                depth = depth.saturating_sub(1);
                while open_modules.last().is_some_and(|open| open.depth > depth) {
                    open_modules.pop();
                }
            }
            Token::Word(keyword) if keyword == "mod" => {
                let [_, Token::Word(name), after, ..] = &tokens[at..] else {
                    continue;
                };
                let attributes = attributes_before(&tokens[..at]);
                let own_cfg_test = has_cfg_test(&attributes);
                match after {
                    Token::Punct(';') => declarations.push(ModuleDeclaration {
                        name: name.clone(),
                        path: path_attribute(&attributes, name)?,
                        inline_modules: open_modules.iter().map(|open| open.name.clone()).collect(),
                        under_cfg_test: own_cfg_test
                            || open_modules.iter().any(|open| open.under_cfg_test),
                    }),
                    Token::Punct('{') => open_modules.push(OpenModule {
                        name: name.clone(),
                        depth: depth + 1,
                        under_cfg_test: own_cfg_test
                            || open_modules.iter().any(|open| open.under_cfg_test),
                    }),
                    Token::Word(_) | Token::Text(_) | Token::Punct(_) => {}
                }
            }
            Token::Word(_) | Token::Text(_) | Token::Punct(_) => {}
        }
    }
    Ok(declarations)
}

/// The `under_cfg_test` of each `mod x;` declaration in `parent`.
fn cfg_test_of_x(parent: &str) -> Vec<bool> {
    module_declarations(parent)
        .unwrap()
        .into_iter()
        .filter(|declaration| declaration.name == "x")
        .map(|declaration| declaration.under_cfg_test)
        .collect()
}

#[test]
fn a_module_is_under_cfg_test_only_with_a_bare_cfg_test_attribute() {
    for (parent, expected) in [
        ("#[cfg(test)]\nmod x;", vec![true]),
        ("#[cfg(test)]\npub mod x;", vec![true]),
        ("#[cfg(test)]\npub(crate) mod x;", vec![true]),
        ("#[cfg(test)]\npub(in crate::records) mod x;", vec![true]),
        ("#[cfg(test)]\n#[allow(dead_code)]\nmod x;", vec![true]),
        ("#[allow(dead_code)]\n#[cfg(test)]\nmod x;", vec![true]),
        ("#[cfg(test)]\n#[path = \"y.rs\"]\nmod x;", vec![true]),
        ("mod x;", vec![false]),
        ("pub mod x;", vec![false]),
        ("#[cfg(not(test))]\nmod x;", vec![false]),
        ("#[cfg(any(test, feature = \"a\"))]\nmod x;", vec![false]),
        ("#[cfg(all(test, unix))]\nmod x;", vec![false]),
        ("#[allow(dead_code)]\nmod x;", vec![false]),
        // The attribute belongs to the module before.
        ("#[cfg(test)]\nmod y;\nmod x;", vec![false]),
        // A comment or a string is no attribute.
        ("// #[cfg(test)]\nmod x;", vec![false]),
        (
            "const A: &str = \"#[cfg(test)] mod x;\";\nmod x;",
            vec![false],
        ),
        // One declaration without it is enough to refuse.
        ("#[cfg(test)]\nmod x;\nmod x;", vec![true, false]),
        // An inline module around it counts, and only while it is open.
        ("#[cfg(test)]\nmod outer {\n    mod x;\n}", vec![true]),
        ("#[cfg(test)]\nmod outer {}\nmod x;", vec![false]),
        ("mod outer {\n    mod x;\n}", vec![false]),
    ] {
        assert_eq!(cfg_test_of_x(parent), expected, "{parent}");
    }
}

#[test]
fn an_inline_module_or_a_use_is_no_declaration_of_a_file() {
    for parent in ["", "mod y;", "#[cfg(test)]\nmod x {}", "use x;"] {
        assert_eq!(cfg_test_of_x(parent), Vec::<bool>::new(), "{parent}");
    }
}

#[test]
fn a_path_attribute_is_read_and_one_the_scan_cannot_follow_is_an_error() {
    let declarations = module_declarations("#[path = \"a/b.rs\"]\nmod x;").unwrap();
    assert_eq!(declarations[0].path.as_deref(), Some("a/b.rs"));
    assert_eq!(module_declarations("mod x;").unwrap()[0].path, None);
    for parent in [
        "#[cfg_attr(test, path = \"a.rs\")]\nmod x;",
        "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod x;",
    ] {
        assert_eq!(
            module_declarations(parent),
            Err(ScanError::PathAttributeNotModelled("x".to_owned())),
            "{parent}"
        );
    }
}
