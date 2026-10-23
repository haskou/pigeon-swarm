// SPDX-License-Identifier: AGPL-3.0-only
//! The rule "`Seed::generate` has exactly one caller, `creation::begin`"
//! (ADR 0001 section 2.5, amendment A2), as a text scan over the crate's
//! source with comments and literals blanked by [`super::code_only`].
//!
//! A use is any of these forms, found in code only:
//!
//! - `Seed::generate` and `<…Seed>::generate`, whatever the path in front;
//! - `Alias::generate` for every alias of `Seed` declared anywhere in the scanned
//!   files, with `… Seed as Alias` (a `use` rename, also in a group) or
//!   `type Alias = …Seed;`, followed to a fixed point (an alias of an alias);
//! - `Self::generate` in a file that has an `impl` block naming `Seed` or an
//!   alias in its header (conservative: a file that also implements another
//!   type with a `generate` function is reported too, and must be split);
//! - all of the above with spaces around `::`, `<` and `>`, with generic
//!   arguments after the name (`Seed::<>::generate`, `<Seed<>>::generate`),
//!   and with raw identifiers (`Seed::r#generate`, `Seed as r#S`).
//!
//! Known escape (a permanent fixture, `clean/known_escape_macro_built_path`):
//! a path assembled by a macro from separate tokens (`$t::generate` with
//! `$t = Seed`) needs macro expansion, so it is a follow-up for a
//! compiler-based check (handbook review stopping rule).

use std::collections::BTreeSet;

use super::code_only;

/// The type whose generator the rule protects.
const SEED_TYPE: &str = "Seed";

/// The function name the rule protects.
const GENERATE: &str = "generate";

/// One place that names the seed generator: (file, enclosing function).
pub type Use = (String, String);

/// Every use of the seed generator in `files` (path, text), with the name of
/// the function that contains it. Aliases are collected over all files first.
pub fn seed_generate_uses(files: &[(String, String)]) -> Vec<Use> {
    let compact: Vec<(String, String)> = files
        .iter()
        .map(|(file, text)| {
            let code = strip_raw_identifiers(&code_only(text));
            (file.clone(), compact_paths(&code))
        })
        .collect();
    let codes: Vec<&str> = compact.iter().map(|(_, code)| code.as_str()).collect();
    let names = seed_names(&codes);
    let mut uses = Vec::new();
    for (file, code) in &compact {
        let mut offsets: BTreeSet<usize> = BTreeSet::new();
        for name in &names {
            offsets.extend(path_calls(code, name));
        }
        if implements_seed(code, &names) {
            offsets.extend(path_calls(code, "Self"));
        }
        uses.extend(
            offsets
                .into_iter()
                .map(|at| (file.clone(), enclosing_function(code, at))),
        );
    }
    uses
}

/// Removes whitespace around `::`, `<` and `>`, so `Seed :: generate` and
/// `< Seed >::generate` read as `Seed::generate` and `<Seed>::generate`.
/// Newlines are kept elsewhere; function names are unaffected.
pub fn compact_paths(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut pending_space = String::new();
    let mut previous: Option<char> = None;
    let mut chars = code.chars().peekable();
    while let Some(character) = chars.next() {
        if character.is_whitespace() {
            pending_space.push(character);
            continue;
        }
        let next_is_colon_pair = character == ':' && chars.peek() == Some(&':');
        let joins = matches!(character, '<' | '>') || next_is_colon_pair;
        let after_join = matches!(previous, Some(':' | '<' | '>'));
        if !(joins || after_join) {
            out.push_str(&pending_space);
        }
        pending_space.clear();
        out.push(character);
        previous = Some(character);
    }
    out.push_str(&pending_space);
    out
}

/// `Seed` plus every alias declared for it (or for an alias) in `codes`.
fn seed_names(codes: &[&str]) -> BTreeSet<String> {
    let mut names = BTreeSet::from([SEED_TYPE.to_owned()]);
    loop {
        let before = names.len();
        for code in codes {
            let found: Vec<String> = names
                .iter()
                .flat_map(|name| aliases_of(code, name))
                .collect();
            names.extend(found);
        }
        if names.len() == before {
            return names;
        }
    }
}

/// Aliases of `name` in `code`: `name as Alias` and `type Alias = …name;`.
fn aliases_of(code: &str, name: &str) -> Vec<String> {
    let mut aliases: Vec<String> = word_offsets(code, name)
        .filter_map(|at| {
            let rest = code[at + name.len()..].trim_start().strip_prefix("as")?;
            rest.starts_with(char::is_whitespace)
                .then(|| identifier_at(rest.trim_start()))
        })
        .collect();
    for at in word_offsets(code, "type") {
        let declaration = &code[at + "type".len()..];
        let Some((alias, rest)) = declaration.split_once('=') else {
            continue;
        };
        let target = rest.split(';').next().unwrap_or_default().trim();
        if target.rsplit("::").next() == Some(name) {
            aliases.push(identifier_at(alias.trim()));
        }
    }
    aliases.retain(|alias| !alias.is_empty());
    aliases
}

/// Offsets of `name::generate` and `name>::generate` where `name` is a whole word.
/// Generic arguments after the name are skipped: `Seed::<>::generate`,
/// `<Seed<>>::generate` (review SL-PS114 r2).
fn path_calls(code: &str, name: &str) -> Vec<usize> {
    word_offsets(code, name)
        .filter(|at| {
            let rest = skip_generic_arguments(&code[at + name.len()..]);
            let rest = rest.trim_start_matches('>');
            rest.strip_prefix("::")
                .is_some_and(|tail| identifier_at(tail) == GENERATE)
        })
        .collect()
}

/// Skips one optional `<…>` or `::<…>` (balanced) at the start of `text`.
fn skip_generic_arguments(text: &str) -> &str {
    let generics = text
        .strip_prefix("::")
        .filter(|rest| rest.starts_with('<'))
        .unwrap_or(text);
    if !generics.starts_with('<') {
        return text;
    }
    let mut depth = 0_usize;
    let mut previous = None;
    for (offset, character) in generics.char_indices() {
        let arrow = previous == Some('-');
        previous = Some(character);
        match character {
            '<' => depth += 1,
            // `->` inside `fn() -> T` is not a closing bracket.
            '>' if !arrow => {
                depth -= 1;
                if depth == 0 {
                    return &generics[offset + 1..];
                }
            }
            _ => {}
        }
    }
    text
}

/// Drops the `r#` of raw identifiers (`r#generate`, `r#S`) so they read like
/// plain ones (review SL-PS114 r2). Runs after [`super::code_only`]: a raw
/// string keeps only its delimiters (`r#"`, `br#"`), and an `r#` there is
/// followed by `"` or preceded by `b`/`c`, so it is left alone.
pub fn strip_raw_identifiers(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut previous: Option<char> = None;
    let mut rest = code;
    while let Some(character) = rest.chars().next() {
        let after = &rest[character.len_utf8()..];
        let raw_identifier = character == 'r'
            && !previous.is_some_and(is_identifier_char)
            && after.strip_prefix('#').is_some_and(|name| {
                name.chars()
                    .next()
                    .is_some_and(|first| first.is_alphabetic() || first == '_')
            });
        if raw_identifier {
            rest = &after[1..];
            previous = Some('#');
            continue;
        }
        out.push(character);
        previous = Some(character);
        rest = after;
    }
    out
}

/// Whether some `impl … {` header in `code` names one of `names` as a word.
fn implements_seed(code: &str, names: &BTreeSet<String>) -> bool {
    word_offsets(code, "impl").any(|at| {
        let header = code[at..].split('{').next().unwrap_or_default();
        names
            .iter()
            .any(|name| word_offsets(header, name).next().is_some())
    })
}

/// Offsets where `word` occurs with no identifier character on either side.
fn word_offsets<'code>(code: &'code str, word: &'code str) -> impl Iterator<Item = usize> + 'code {
    code.match_indices(word)
        .map(|(at, _)| at)
        .filter(move |at| {
            let before = code[..*at].chars().next_back();
            let after = code[at + word.len()..].chars().next();
            !before.is_some_and(is_identifier_char) && !after.is_some_and(is_identifier_char)
        })
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// The identifier at the start of `text` (empty if there is none).
fn identifier_at(text: &str) -> String {
    text.chars()
        .take_while(|c| is_identifier_char(*c))
        .collect()
}

/// The name of the last `fn` declared before byte offset `at` (empty if none).
pub fn enclosing_function(code: &str, at: usize) -> String {
    word_offsets(&code[..at], "fn")
        .last()
        .map(|start| identifier_at(code[start + "fn".len()..].trim_start()))
        .unwrap_or_default()
}
