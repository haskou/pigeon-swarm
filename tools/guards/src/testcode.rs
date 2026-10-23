// SPDX-License-Identifier: AGPL-3.0-only
//! Which tokens of a Rust file are test-only code: the syntax under an
//! outer `#[cfg(test)]`, or the whole file under a `#![cfg(test)]` in the
//! file's leading block of inner attributes (PS-236: anywhere else, such as
//! inside the token tree of a macro call or definition, it is normal code).
//!
//! Only the exact attribute `cfg(test)` counts. `cfg(all(test, …))`,
//! `cfg_attr(…)` and `cfg(not(…))` forms are read as normal code.
//!
//! The end of the annotated syntax is found lexically, in one of two ways:
//! - an item that starts with an item keyword ([`BODY_ITEM_KEYWORDS`], after
//!   an optional `pub`/`pub(…)`, or `const fn`) ends at its first top-level
//!   `;` or at the `}` closing its first top-level `{`, so the commas and
//!   `<…>` of its generics do not end it;
//! - anything else (a `const`/`static`/`let`/`type`/`use` item, an inline
//!   `const { … }` block, a statement or expression, a generic parameter
//!   including lifetimes and `const` parameters, a function or closure
//!   parameter, a field, an enum variant, a struct-expression field, a
//!   match arm) ends at the first top-level `,`, `;`, `|` or `>` (not the
//!   `>` of `->` or `=>`), at a closing bracket of the enclosing group, or
//!   at the `}` closing its first top-level `{`.
//!
//! What is guaranteed, and pinned by the tests below for each of those
//! positions: the skipped range ends where the annotated syntax ends, or
//! earlier (then the guard scans test code as normal code, which can only
//! add findings). The rule is lexical, so syntax not listed above, such as
//! an unstable form, is not covered; a reviewer finding one adds a test and
//! an adversarial fixture (`fixtures/adversarial/cfg-test-positions`).

use crate::lexer::{Token, TokenKind};
use std::ops::Range;

/// Keywords that start an item ending at its body (or at `;`): the commas
/// and angle brackets of its generics do not end it.
const BODY_ITEM_KEYWORDS: &[&str] = &[
    "mod",
    "fn",
    "impl",
    "struct",
    "enum",
    "union",
    "trait",
    "extern",
    "unsafe",
    "async",
    "macro_rules",
];

/// Keywords after `const` that make it a function (`const fn`, `const
/// unsafe fn`, …), which ends at its body.
const CONST_FN_QUALIFIERS: &[&str] = &["fn", "unsafe", "async", "extern"];

/// The test-only parts of one file, as token indices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestCode {
    /// The file's leading inner attributes include `#![cfg(test)]`: every
    /// token is test-only.
    pub whole_file: bool,
    /// Token ranges of the items under `#[cfg(test)]`, attribute included.
    pub items: Vec<Range<usize>>,
}

impl TestCode {
    /// Whether the token at `token_index` is compiled only for tests.
    #[must_use]
    pub fn contains(&self, token_index: usize) -> bool {
        self.whole_file || self.items.iter().any(|item| item.contains(&token_index))
    }
}

/// The test-only parts of the file whose tokens are `tokens`.
#[must_use]
pub fn test_code(tokens: &[Token]) -> TestCode {
    let mut out = TestCode {
        whole_file: leading_inner_attributes_include_cfg_test(tokens),
        items: Vec::new(),
    };
    let mut index = 0;
    while index < tokens.len() {
        if let Some(attribute) = attribute_at(tokens, index) {
            if attribute.is_cfg_test && !attribute.inner {
                let end = item_end(tokens, attribute.end);
                out.items.push(index..end);
                index = end;
            } else {
                index = attribute.end;
            }
            continue;
        }
        index += 1;
    }
    out
}

/// Whether the inner attributes that open the file (`#![…]`, one after the
/// other, from the first token) include exactly `#![cfg(test)]`. Rust
/// accepts an inner attribute only there, so a `#![cfg(test)]` that comes
/// after any other token is inside a macro token tree or is not an inner
/// attribute of the file, and hides nothing.
fn leading_inner_attributes_include_cfg_test(tokens: &[Token]) -> bool {
    let mut index = 0;
    let mut found = false;
    while let Some(attribute) = attribute_at(tokens, index) {
        if !attribute.inner {
            break;
        }
        found |= attribute.is_cfg_test;
        index = attribute.end;
    }
    found
}

/// An attribute found at a token index.
struct Attribute {
    /// `#![…]` rather than `#[…]`.
    inner: bool,
    /// Exactly `cfg(test)`.
    is_cfg_test: bool,
    /// Index just after its closing `]`.
    end: usize,
}

fn attribute_at(tokens: &[Token], index: usize) -> Option<Attribute> {
    if !tokens.get(index)?.is_punct('#') {
        return None;
    }
    let inner = tokens
        .get(index + 1)
        .is_some_and(|token| token.is_punct('!'));
    let open = index + 1 + usize::from(inner);
    if !tokens.get(open)?.is_punct('[') {
        return None;
    }
    let close = matching(tokens, open)?;
    let body = &tokens[open + 1..close];
    let is_cfg_test = body.len() == 4
        && body[0].ident() == Some("cfg")
        && body[1].is_punct('(')
        && body[2].ident() == Some("test")
        && body[3].is_punct(')');
    Some(Attribute {
        inner,
        is_cfg_test,
        end: close + 1,
    })
}

/// Index of the token closing the group opened at `open`.
fn matching(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// The index just after the syntax that starts at `start` (after its
/// `#[cfg(test)]`), or the end of the file. See the module docs.
fn item_end(tokens: &[Token], start: usize) -> usize {
    let mut index = start;
    while let Some(attribute) = attribute_at(tokens, index) {
        index = attribute.end;
    }
    if starts_body_item(tokens, index) {
        body_item_end(tokens, index)
    } else {
        other_syntax_end(tokens, index)
    }
}

/// End of an item that starts with an item keyword: its first top-level
/// `;`, the `}` of its first top-level `{`, or a closing bracket of the
/// enclosing group.
fn body_item_end(tokens: &[Token], mut index: usize) -> usize {
    let mut depth = 0usize;
    while index < tokens.len() {
        match tokens[index].kind {
            TokenKind::Punct('{') if depth == 0 => return block_end(tokens, index),
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => match depth.checked_sub(1) {
                Some(outer) => depth = outer,
                None => return index,
            },
            TokenKind::Punct(';') if depth == 0 => return index + 1,
            _ => {}
        }
        index += 1;
    }
    tokens.len()
}

/// End of any other annotated syntax: the first top-level `,`, `;`, `|`
/// or `>` (not of `->`/`=>`), a closing bracket of the enclosing group, or
/// the `}` of its first top-level `{`.
fn other_syntax_end(tokens: &[Token], mut index: usize) -> usize {
    let mut depth = 0usize;
    while index < tokens.len() {
        match tokens[index].kind {
            TokenKind::Punct('{') if depth == 0 => return block_end(tokens, index),
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => match depth.checked_sub(1) {
                Some(outer) => depth = outer,
                None => return index,
            },
            TokenKind::Punct(';') if depth == 0 => return index + 1,
            TokenKind::Punct(',' | '|') if depth == 0 => return index,
            TokenKind::Punct('>') if depth == 0 && !is_arrow_head(tokens, index) => return index,
            _ => {}
        }
        index += 1;
    }
    tokens.len()
}

/// The index just after the `}` closing the `{` at `open` (or the end of
/// the file when it never closes).
fn block_end(tokens: &[Token], open: usize) -> usize {
    matching(tokens, open).map_or(tokens.len(), |close| close + 1)
}

/// Whether the `>` at `index` is the head of `->` or `=>`.
fn is_arrow_head(tokens: &[Token], index: usize) -> bool {
    index > 0
        && tokens[index - 1].end == tokens[index].start
        && (tokens[index - 1].is_punct('-') || tokens[index - 1].is_punct('='))
}

/// Whether the syntax at `index` starts with an item keyword (after an
/// optional `pub` or `pub(…)`), or is a `const fn`.
fn starts_body_item(tokens: &[Token], mut index: usize) -> bool {
    if tokens
        .get(index)
        .is_some_and(|token| token.is_keyword("pub"))
    {
        index += 1;
        if tokens.get(index).is_some_and(|token| token.is_punct('(')) {
            index = matching(tokens, index).map_or(tokens.len(), |close| close + 1);
        }
    }
    let Some(keyword) = tokens.get(index) else {
        return false;
    };
    let is_const_fn = keyword.is_keyword("const")
        && tokens.get(index + 1).is_some_and(|next| {
            CONST_FN_QUALIFIERS
                .iter()
                .any(|qualifier| next.is_keyword(qualifier))
        });
    is_const_fn
        || BODY_ITEM_KEYWORDS
            .iter()
            .any(|item| keyword.is_keyword(item))
}

#[cfg(test)]
mod tests {
    use super::test_code;
    use crate::lexer::tokens;

    /// The identifiers of `src` that are test-only.
    fn test_idents(src: &str) -> Vec<String> {
        let tokens = tokens(src);
        let code = test_code(&tokens);
        tokens
            .iter()
            .enumerate()
            .filter(|(index, _)| code.contains(*index))
            .filter_map(|(_, token)| token.ident().map(str::to_owned))
            .filter(|name| name.starts_with('t'))
            .collect()
    }

    #[test]
    fn a_cfg_test_module_is_test_only_and_the_next_item_is_not() {
        let src = "#[cfg(test)]\nmod tests { fn t1() {} }\nfn real() {}\n#[cfg(test)] mod t2; fn real2() {}";
        assert_eq!(test_idents(src), ["test", "tests", "t1", "test", "t2"]);
    }

    #[test]
    fn const_and_use_items_end_at_or_before_their_semicolon() {
        let src = "#[cfg(test)] const T1: S = S { a: 1 }; fn real() {}\n#[cfg(test)] use t2::{t3, t4}; fn real2() {}";
        assert_eq!(test_idents(src), ["test", "test", "t2", "t3", "t4"]);
    }

    #[test]
    fn a_const_fn_ends_at_its_body() {
        let src = "#[cfg(test)] const fn t1() -> u8 { 1 } fn real() { let x = 2; }";
        assert_eq!(test_idents(src), ["test", "t1"]);
    }

    #[test]
    fn arrows_and_generics_do_not_end_an_item_signature() {
        let src = "#[cfg(test)] fn t1(a: u8) -> u8 { t2() } fn real() {}";
        assert_eq!(test_idents(src), ["test", "t1", "t2"]);
        let src = "#[cfg(test)] pub(crate) fn t1<T, U: Into<T>>() -> U { t2() } fn real() {}";
        assert_eq!(test_idents(src), ["test", "t1", "t2"]);
    }

    /// Asserts that every identifier starting with `real` is normal code.
    fn assert_real_is_normal(src: &str) {
        let tokens = tokens(src);
        let code = test_code(&tokens);
        let hidden: Vec<&str> = tokens
            .iter()
            .enumerate()
            .filter(|(index, _)| code.contains(*index))
            .filter_map(|(_, token)| token.ident())
            .filter(|name| name.starts_with("real"))
            .collect();
        assert!(hidden.is_empty(), "{src}: hides {hidden:?}");
    }

    /// Asserts the exact test-only identifiers and that no `real*` one is.
    fn assert_split(src: &str, test_only: &[&str]) {
        assert_eq!(test_idents(src), test_only, "{src}");
        assert_real_is_normal(src);
    }

    #[test]
    fn a_cfg_test_generic_parameter_does_not_hide_the_item() {
        // SL-PS130 E1 and C4: the parameter ends at its `>` or `,`.
        assert_split(
            "fn real<#[cfg(test)] t1>() -> u64 { real2() }",
            &["test", "t1"],
        );
        assert_split(
            "fn real<'a, #[cfg(test)] 'b>(x: &'a u8) -> u64 { real2() }",
            &["test"],
        );
        assert_split(
            "fn real<#[cfg(test)] const t1: usize>() { real2() }",
            &["test", "t1"],
        );
        // Errs early inside the bound's `<…>`: `U` is scanned.
        assert_split(
            "struct real<#[cfg(test)] t1: Into<u8>, U>(U);",
            &["test", "t1"],
        );
        assert_split(
            "impl<#[cfg(test)] t1, U> real for U { fn real2() {} }",
            &["test", "t1"],
        );
    }

    #[test]
    fn an_inline_const_block_ends_at_its_brace() {
        // SL-PS130 E2.
        assert_split(
            "fn f() -> u64 {\n    #[cfg(test)]\n    const { t1() }\n    let real: u64 = real2();\n    real\n}",
            &["test", "t1"],
        );
    }

    #[test]
    fn fields_and_tuple_fields_end_at_their_comma_or_the_closing_bracket() {
        assert_split(
            "struct S { #[cfg(test)] t1: u8, real: u8 }",
            &["test", "t1"],
        );
        assert_split(
            "struct S { real: u8, #[cfg(test)] t1: Vec<u8> } fn real2() {}",
            &["test", "t1"],
        );
        assert_split(
            "struct S(#[cfg(test)] t1, real); fn real2() {}",
            &["test", "t1"],
        );
    }

    #[test]
    fn enum_variants_end_at_their_comma_or_body() {
        assert_split(
            "enum E { #[cfg(test)] t1 { t2: u8 }, real(u8), #[cfg(test)] t3(u8), real2 }",
            &["test", "t1", "t2", "test", "t3"],
        );
        assert_split("enum E { #[cfg(test)] t1 = 3, real }", &["test", "t1"]);
    }

    #[test]
    fn match_arms_end_at_their_comma_or_block_body() {
        assert_split(
            "fn f() { match x { #[cfg(test)] t1 => { t2() } real => real2(), } }",
            &["test", "t1", "t2"],
        );
        assert_split(
            "fn f() { match x { #[cfg(test)] t1 if a > b => t2, real => real2() } }",
            &["test", "t1"],
        );
    }

    #[test]
    fn function_and_closure_parameters_end_at_their_separator() {
        assert_split(
            "fn f(#[cfg(test)] t1: u8, real: u8) -> u64 { real2() }",
            &["test", "t1"],
        );
        // SL-PS130 C2.
        assert_split(
            "fn f(real: u8, #[cfg(test)] t1: u8) -> u64 { real2() }",
            &["test", "t1"],
        );
        assert_split(
            "fn f() { let g = |#[cfg(test)] t1: u8, real: u8| real2(); }",
            &["test", "t1"],
        );
        assert_split(
            "fn f() { let g = |real: u8, #[cfg(test)] t1: u8| real2(); }",
            &["test", "t1"],
        );
    }

    #[test]
    fn struct_expression_fields_end_at_their_comma() {
        assert_split(
            "fn f() { S { #[cfg(test)] t1: t2(), real: real2() }; }",
            &["test", "t1", "t2"],
        );
    }

    #[test]
    fn statements_and_expression_attributes_end_where_the_statement_ends() {
        assert_split("fn f() { #[cfg(test)] t1(); real(); }", &["test", "t1"]);
        assert_split("fn f() { #[cfg(test)] { t1(); } real(); }", &["test", "t1"]);
        assert_split(
            "fn f() { #[cfg(test)] 'a: loop { t1() } real(); }",
            &["test", "t1"],
        );
        assert_split(
            "fn f() { #[cfg(test)] unsafe { t1() } real(); }",
            &["test", "t1"],
        );
        assert_split("fn f() { #[cfg(test)] t1!(x); real(); }", &["test", "t1"]);
        assert_split("fn f() { #[cfg(test)] t1! { x } real(); }", &["test", "t1"]);
        assert_split(
            "fn f() { #[cfg(test)] let t1 = S { t2: 1 }; real(); }",
            &["test", "t1", "t2"],
        );
        // Errs early: the `else` block is scanned.
        assert_split(
            "fn f() { #[cfg(test)] if t1 { t2() } else { real() } }",
            &["test", "t1", "t2"],
        );
        assert_split(
            "fn f() { #[cfg(test)] static t1: u8 = 1; real(); }",
            &["test", "t1"],
        );
    }

    #[test]
    fn a_comparison_in_a_match_guard_does_not_hide_later_arms() {
        let src = "fn f() { match x { #[cfg(test)] t1 if a < b => t2, real => real() } }";
        assert_eq!(test_idents(src), ["test", "t1", "t2"]);
    }

    #[test]
    fn a_match_arm_ends_at_its_comma() {
        let src = "fn f() { match x { #[cfg(test)] t1 => t2, real => real() } }";
        assert_eq!(test_idents(src), ["test", "t1", "t2"]);
    }

    #[test]
    fn a_statement_ends_at_its_semicolon() {
        let src = "fn f() { #[cfg(test)] let t1 = t2(); real(); }";
        assert_eq!(test_idents(src), ["test", "t1", "t2"]);
    }

    #[test]
    fn stacked_attributes_belong_to_the_same_item() {
        let src = "#[cfg(test)]\n#[allow(dead_code)]\nfn t1() {}\nfn real() {}";
        assert_eq!(test_idents(src), ["test", "t1"]);
    }

    #[test]
    fn an_inner_cfg_test_at_the_top_makes_the_whole_file_test_only() {
        let top = tokens("#![cfg(test)]\nfn t1() {}\n");
        assert!(test_code(&top).whole_file);
        let nested = tokens("mod m { #![cfg(test)] }\nfn real() {}\n");
        assert!(!test_code(&nested).whole_file);
    }

    #[test]
    fn the_inner_cfg_test_may_follow_other_leading_inner_attributes() {
        let src = "#![allow(dead_code)]\n#![cfg(test)]\n#![deny(unused)]\nfn t1() {}\n";
        assert!(test_code(&tokens(src)).whole_file);
    }

    #[test]
    fn an_inner_cfg_test_inside_a_macro_token_tree_hides_nothing() {
        for src in [
            "hide!(#![cfg(test)]);\nfn real() {}",
            "hide![#![cfg(test)]];\nfn real() {}",
            "hide!{#![cfg(test)]}\nfn real() {}",
            "macro_rules! m ( () => ( #![cfg(test)] ) );\nfn real() {}",
            "macro_rules! m [ () => [ #![cfg(test)] ] ];\nfn real() {}",
            "macro_rules! m { () => { #![cfg(test)] } }\nfn real() {}",
            "fn before() {}\n#![cfg(test)]\nfn real() {}",
            "#[derive(Debug)]\n#![cfg(test)]\nfn real() {}",
            "use a::b;\n#![cfg(test)]\nfn real() {}",
        ] {
            let code = test_code(&tokens(src));
            assert!(!code.whole_file, "{src}");
            assert!(code.items.is_empty(), "{src}");
        }
    }

    #[test]
    fn other_cfg_forms_are_not_test_only() {
        for src in [
            "#[cfg(all(test, unix))] fn t1() {}",
            "#[cfg(not(test))] fn t1() {}",
            "#[cfg_attr(test, allow(x))] fn t1() {}",
            "#[cfg(any(test, feature = \"x\"))] fn t1() {}",
            "// #[cfg(test)]\nfn t1() {}",
            "const S: &str = \"#[cfg(test)]\"; fn t1() {}",
        ] {
            assert!(test_idents(src).is_empty(), "{src}: {:?}", test_idents(src));
        }
    }

    #[test]
    fn an_unclosed_item_runs_to_the_end_of_the_file() {
        let src = "#[cfg(test)] mod tests { fn t1() {";
        assert_eq!(test_idents(src), ["test", "tests", "t1"]);
    }
}
