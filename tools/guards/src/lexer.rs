// SPDX-License-Identifier: AGPL-3.0-only
//! A small Rust lexer shared by the source scanners.
//!
//! Two views of a source file:
//! - character views ([`strip_comments`], [`strip_comments_and_literals`])
//!   that keep every character position, so line numbers and indices line
//!   up with the original text ([`crate::cfgscan`] works on these);
//! - a token view ([`tokens`]) over the comment-free text, with the decoded
//!   value of plain and raw string literals ([`crate::srcscan`] works on
//!   this one).
//!
//! A shebang line is blanked first, with the rule of `rustc_lexer`
//! (`strip_shebang`, see [`shebang_end`]): without it, a first line such as
//! `#!/usr/bin/env pigeon /*` would open a comment that hides the whole file
//! from every scanner while rustc compiles it (PS-242, SL review).
//!
//! The lexer knows comments (nested block comments too), string literals
//! (plain, raw, byte, C), char and byte literals, lifetimes, raw
//! identifiers and numbers; everything else is a one-character punctuation
//! token. It never fails: unterminated input ends the current token.

/// Whether `character` can be part of an identifier (or a number).
#[must_use]
pub fn is_ident_char(character: char) -> bool {
    character == '_' || character.is_alphanumeric()
}

/// Whether `character` is whitespace for rustc: the Unicode
/// `Pattern_White_Space` property, exactly these 11 code points: tab, line
/// feed, vertical tab, form feed, carriage return, space, U+0085 (next
/// line), U+200E and U+200F (left-to-right and right-to-left marks), U+2028
/// and U+2029 (line and paragraph separators). It is not `char::is_whitespace`
/// (`White_Space`): that one contains U+00A0 and U+2000..U+200A among others,
/// which rustc does not skip, and misses the two direction marks, which it
/// does. Every decision of the scanners that mirrors a rustc token boundary
/// uses this one (PS-242 review; `rustc_lexer::is_whitespace`).
#[must_use]
pub fn rustc_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{9}'..='\u{d}' | ' ' | '\u{85}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
    )
}

fn blank(character: char) -> char {
    if character == '\n' { '\n' } else { ' ' }
}

/// Returns `src` with comments and literal contents replaced by spaces.
/// Line breaks are kept, so line numbers stay valid.
#[must_use]
pub fn strip_comments_and_literals(src: &str) -> String {
    strip(src, true)
}

/// Returns `src` with comments replaced by spaces and literals kept as they
/// are. Char `k` of the result is char `k` of
/// [`strip_comments_and_literals`], so the two line up index by index.
#[must_use]
pub fn strip_comments(src: &str) -> String {
    strip(src, false)
}

fn strip(src: &str, blank_literals: bool) -> String {
    let literal = |character: char| {
        if blank_literals {
            blank(character)
        } else {
            character
        }
    };
    let mut chars: Vec<char> = src.chars().collect();
    if let Some((start, end)) = shebang_range(&chars) {
        chars[start..end].fill(' ');
    }
    let mut out = String::with_capacity(src.len());
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        let next = chars.get(index + 1).copied();
        let after_ident = index > 0 && is_ident_char(chars[index - 1]);
        let end = if character == '/' && next == Some('/') {
            line_comment_end(&chars, index)
        } else if character == '/' && next == Some('*') {
            block_comment_end(&chars, index)
        } else {
            if let Some(end) = literal_end(&chars, index, after_ident) {
                out.extend(chars[index..end].iter().map(|&k| literal(k)));
                index = end;
            } else {
                out.push(character);
                index += 1;
            }
            continue;
        };
        out.extend(chars[index..end].iter().map(|&k| blank(k)));
        index = end;
    }
    out
}

/// The shebang line of a file as a char range, if rustc sees one: the file
/// (after an optional byte order mark, which rustc strips first) starts with
/// `#!`, and the next token after it, skipping whitespace and non-doc
/// comments, is not `[` (then it is an inner attribute: `#![…]`, `#! [..]`,
/// `#!/*c*/[..]`). The range ends before the line break, which stays.
fn shebang_range(chars: &[char]) -> Option<(usize, usize)> {
    let start = usize::from(chars.first() == Some(&'\u{feff}'));
    if chars.get(start) != Some(&'#') || chars.get(start + 1) != Some(&'!') {
        return None;
    }
    if next_token_is_open_bracket(chars, start + 2) {
        return None;
    }
    Some((start, line_comment_end(chars, start)))
}

/// Whether the first token at or after `index`, skipping whitespace and
/// ordinary (non-doc) comments, is `[`. A doc comment, an unterminated
/// ordinary block comment or the end of the text is not.
fn next_token_is_open_bracket(chars: &[char], mut index: usize) -> bool {
    while index < chars.len() {
        let character = chars[index];
        let next = chars.get(index + 1).copied();
        let third = chars.get(index + 2).copied();
        if rustc_whitespace(character) {
            index += 1;
        } else if character == '/' && next == Some('/') {
            // `///x` and `//!` are doc comments (`////` is not).
            let is_doc =
                (third == Some('/') && chars.get(index + 3) != Some(&'/')) || third == Some('!');
            if is_doc {
                return false;
            }
            index = line_comment_end(chars, index);
        } else if character == '/' && next == Some('*') {
            // `/**x*/` and `/*!` are doc comments (`/***` and `/**/` are not).
            let is_doc = (third == Some('*')
                && chars.get(index + 3) != Some(&'*')
                && chars.get(index + 3) != Some(&'/'))
                || third == Some('!');
            if is_doc {
                return false;
            }
            index = block_comment_end(chars, index);
        } else {
            return character == '[';
        }
    }
    false
}

fn line_comment_end(chars: &[char], start: usize) -> usize {
    chars[start..]
        .iter()
        .position(|&k| k == '\n')
        .map_or(chars.len(), |offset| start + offset)
}

/// End of the (possibly nested) block comment starting at `start`.
fn block_comment_end(chars: &[char], start: usize) -> usize {
    let mut depth = 0usize;
    let mut index = start;
    while index < chars.len() {
        if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
            depth += 1;
            index += 2;
        } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return index;
            }
        } else {
            index += 1;
        }
    }
    chars.len()
}

/// If a literal (string, char, byte, raw or prefixed string) starts at
/// `start`, the index just after it. Lifetimes and labels are not literals.
/// `after_ident` says the previous char continues an identifier, so a
/// `b`, `c` or `r` there is not a literal prefix.
fn literal_end(chars: &[char], start: usize, after_ident: bool) -> Option<usize> {
    if let Some((body, hashes)) = raw_string_start(chars, start, after_ident) {
        return Some(raw_string_end(chars, body, hashes));
    }
    let quote_at = match (chars.get(start), chars.get(start + 1)) {
        (Some('b' | 'c'), Some('"')) | (Some('b'), Some('\'')) if !after_ident => start + 1,
        (Some('"' | '\''), _) => start,
        _ => return None,
    };
    if chars[quote_at] == '"' {
        Some(quoted_end(chars, quote_at, '"'))
    } else {
        char_literal_end(chars, quote_at)
    }
}

/// End of a raw string whose body starts at `body` and closes with `"`
/// followed by `hashes` `#`.
fn raw_string_end(chars: &[char], body: usize, hashes: usize) -> usize {
    let mut index = body;
    while index < chars.len() {
        if chars[index] == '"' && (1..=hashes).all(|k| chars.get(index + k) == Some(&'#')) {
            return index + hashes + 1;
        }
        index += 1;
    }
    chars.len()
}

/// End of a literal opened by `quote` at `open`, with backslash escapes.
fn quoted_end(chars: &[char], open: usize, quote: char) -> usize {
    let mut index = open + 1;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 2,
            character if character == quote => return index + 1,
            _ => index += 1,
        }
    }
    chars.len()
}

/// End of a char literal at `open` (`'x'`, `'\n'`, `'\u{…}'`), or `None`
/// for a lifetime or label (`'a`, `'static`).
fn char_literal_end(chars: &[char], open: usize) -> Option<usize> {
    if chars.get(open + 1) == Some(&'\\') {
        let mut index = open + 3;
        while index < chars.len() && chars[index] != '\'' && chars[index] != '\n' {
            index += 1;
        }
        return Some((index + 1).min(chars.len()));
    }
    (chars.get(open + 2) == Some(&'\'')).then_some(open + 3)
}

/// If a raw string literal (`r"…"`, `r#"…"#`, `br"…"`, `cr"…"`) starts at
/// `start`, returns the index of its first body char and its number of
/// `#`. `after_ident` says the previous char continues an identifier (then
/// `r` is not a prefix).
#[must_use]
pub fn raw_string_start(chars: &[char], start: usize, after_ident: bool) -> Option<(usize, usize)> {
    if after_ident {
        return None;
    }
    let r_at = match (chars.get(start), chars.get(start + 1)) {
        (Some('r'), _) => start,
        (Some('b' | 'c'), Some('r')) => start + 1,
        _ => return None,
    };
    let mut index = r_at + 1;
    while chars.get(index) == Some(&'#') {
        index += 1;
    }
    (chars.get(index) == Some(&'"')).then_some((index + 1, index - r_at - 1))
}

/// Index of the `)` matching the `(` at `open`, if any.
#[must_use]
pub fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, &character) in chars.iter().enumerate().skip(open) {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// What a token is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// An identifier or keyword.
    Ident {
        /// The name, without the `r#` of a raw identifier.
        name: String,
        /// Written as a raw identifier (`r#name`), so never a keyword.
        raw: bool,
    },
    /// A plain (`"…"`) or raw (`r#"…"#`) string literal: its value, or
    /// `None` when it holds an escape the lexer does not decode (anything
    /// but `\\` and `\"`).
    Str(Option<String>),
    /// Any other literal: char, byte, byte or C string, number.
    OtherLiteral,
    /// A lifetime or label (`'a`).
    Lifetime,
    /// One punctuation character.
    Punct(char),
}

/// One token with its position in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// What the token is.
    pub kind: TokenKind,
    /// 1-based line of its first character.
    pub line: usize,
    /// Char index of its first character in the source.
    pub start: usize,
    /// Char index just after it.
    pub end: usize,
}

impl Token {
    /// Whether this is the punctuation `expected`.
    #[must_use]
    pub fn is_punct(&self, expected: char) -> bool {
        self.kind == TokenKind::Punct(expected)
    }

    /// The identifier name, if this is an identifier (raw or not).
    #[must_use]
    pub fn ident(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Ident { name, .. } => Some(name),
            _ => None,
        }
    }

    /// Whether this is the keyword `keyword` (a raw identifier never is).
    #[must_use]
    pub fn is_keyword(&self, keyword: &str) -> bool {
        matches!(&self.kind, TokenKind::Ident { name, raw: false } if name == keyword)
    }
}

/// The tokens of `src`, comments skipped.
#[must_use]
pub fn tokens(src: &str) -> Vec<Token> {
    let chars: Vec<char> = strip_comments(src).chars().collect();
    let mut out = Vec::new();
    let mut line = 1;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if rustc_whitespace(character) {
            line += usize::from(character == '\n');
            index += 1;
            continue;
        }
        let (kind, end) = token_at(&chars, index);
        out.push(Token {
            kind,
            line,
            start: index,
            end,
        });
        line += chars[index..end].iter().filter(|&&k| k == '\n').count();
        index = end;
    }
    out
}

/// The index just after the bracket group whose opening bracket is at `open`.
pub(crate) fn group_end(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// The token starting at `start` (not whitespace) and the index after it.
fn token_at(chars: &[char], start: usize) -> (TokenKind, usize) {
    if let Some((body, hashes)) = raw_string_start(chars, start, false) {
        let end = raw_string_end(chars, body, hashes);
        let kind = if chars[start] == 'r' {
            let body_end = end.saturating_sub(hashes + 1).max(body);
            TokenKind::Str(Some(chars[body..body_end].iter().collect()))
        } else {
            TokenKind::OtherLiteral
        };
        return (kind, end);
    }
    if chars[start] == '"' {
        return plain_string(chars, start);
    }
    if let Some(end) = literal_end(chars, start, false) {
        return (TokenKind::OtherLiteral, end);
    }
    if chars[start] == '\'' {
        let end = ident_end(chars, start + 1);
        return (TokenKind::Lifetime, end);
    }
    let raw_ident = chars[start] == 'r'
        && chars.get(start + 1) == Some(&'#')
        && chars.get(start + 2).is_some_and(|&k| is_ident_char(k));
    let name_start = if raw_ident { start + 2 } else { start };
    if is_ident_char(chars[name_start]) {
        let end = ident_end(chars, name_start);
        if chars[name_start].is_ascii_digit() {
            return (TokenKind::OtherLiteral, end);
        }
        let name = chars[name_start..end].iter().collect();
        return (
            TokenKind::Ident {
                name,
                raw: raw_ident,
            },
            end,
        );
    }
    (TokenKind::Punct(chars[start]), start + 1)
}

fn ident_end(chars: &[char], start: usize) -> usize {
    let mut index = start;
    while index < chars.len() && is_ident_char(chars[index]) {
        index += 1;
    }
    index
}

/// A `"…"` literal at `open`: decoded when it only escapes `\` and `"`.
fn plain_string(chars: &[char], open: usize) -> (TokenKind, usize) {
    let mut value = String::new();
    let mut decodable = true;
    let mut index = open + 1;
    while index < chars.len() {
        match chars[index] {
            '"' => {
                let kind = TokenKind::Str(decodable.then_some(value));
                return (kind, index + 1);
            }
            '\\' => {
                match chars.get(index + 1) {
                    Some(&escaped @ ('\\' | '"')) => value.push(escaped),
                    _ => decodable = false,
                }
                index += 2;
            }
            character => {
                value.push(character);
                index += 1;
            }
        }
    }
    (TokenKind::OtherLiteral, chars.len())
}

/// Whitespace and invisible-character cases, shared by the tests of the
/// lexer and of the scanners that mirror a rustc token boundary (PS-242
/// review). Each row is `(character, is rustc whitespace, name)`. A change
/// to the lexer or to a scanner's notion of whitespace is checked against
/// every row: add a row for each new case a review finds.
#[cfg(test)]
pub(crate) const WHITESPACE_CORPUS: &[(char, bool, &str)] = &[
    // The 11 code points of `Pattern_White_Space`, the only whitespace rustc has.
    ('\u{9}', true, "tab"),
    ('\n', true, "line feed"),
    ('\u{b}', true, "vertical tab"),
    ('\u{c}', true, "form feed"),
    ('\r', true, "carriage return"),
    (' ', true, "space"),
    ('\u{85}', true, "next line"),
    ('\u{200e}', true, "left-to-right mark"),
    ('\u{200f}', true, "right-to-left mark"),
    ('\u{2028}', true, "line separator"),
    ('\u{2029}', true, "paragraph separator"),
    // `White_Space` characters that rustc does not skip.
    ('\u{a0}', false, "no-break space"),
    ('\u{1680}', false, "ogham space mark"),
    ('\u{2000}', false, "en quad"),
    ('\u{2001}', false, "em quad"),
    ('\u{2002}', false, "en space"),
    ('\u{2003}', false, "em space"),
    ('\u{2004}', false, "three-per-em space"),
    ('\u{2005}', false, "four-per-em space"),
    ('\u{2006}', false, "six-per-em space"),
    ('\u{2007}', false, "figure space"),
    ('\u{2008}', false, "punctuation space"),
    ('\u{2009}', false, "thin space"),
    ('\u{200a}', false, "hair space"),
    ('\u{202f}', false, "narrow no-break space"),
    ('\u{205f}', false, "medium mathematical space"),
    ('\u{3000}', false, "ideographic space"),
    // Invisible characters that are no whitespace for anyone.
    ('\u{ad}', false, "soft hyphen"),
    ('\u{180e}', false, "mongolian vowel separator"),
    ('\u{200b}', false, "zero width space"),
    ('\u{200c}', false, "zero width non-joiner"),
    ('\u{200d}', false, "zero width joiner"),
    ('\u{202a}', false, "left-to-right embedding"),
    ('\u{202e}', false, "right-to-left override"),
    ('\u{2060}', false, "word joiner"),
    ('\u{2066}', false, "left-to-right isolate"),
    ('\u{feff}', false, "byte order mark inside a file"),
];

#[cfg(test)]
mod tests {
    use super::{
        Token, TokenKind, WHITESPACE_CORPUS, rustc_whitespace, strip_comments,
        strip_comments_and_literals, tokens,
    };

    /// The identifiers of `src`, in order.
    fn idents(src: &str) -> Vec<String> {
        tokens(src)
            .iter()
            .filter_map(|token| token.ident().map(str::to_owned))
            .collect()
    }

    #[test]
    fn rustc_whitespace_is_exactly_the_eleven_pattern_white_space_code_points() {
        let listed: Vec<char> = WHITESPACE_CORPUS
            .iter()
            .filter(|(_, pattern, _)| *pattern)
            .map(|(character, _, _)| *character)
            .collect();
        assert_eq!(listed.len(), 11);
        for (character, expected, name) in WHITESPACE_CORPUS {
            assert_eq!(rustc_whitespace(*character), *expected, "{name}");
        }
        // Nothing outside the corpus is whitespace for rustc: check the
        // Basic Multilingual Plane against the eleven.
        for code in 0..=0xffff_u32 {
            if let Some(character) = char::from_u32(code) {
                assert_eq!(
                    rustc_whitespace(character),
                    listed.contains(&character),
                    "U+{code:04X}"
                );
            }
        }
    }

    #[test]
    fn only_rustc_whitespace_between_the_bang_and_the_bracket_keeps_an_inner_attribute() {
        // (b) of the review: with a direction mark rustc reads an attribute and
        // the code on the line is real; (a): with a no-break space rustc strips
        // the line as a shebang.
        for (character, pattern, name) in WHITESPACE_CORPUS {
            let src = format!("#!{character}[allow(dead_code)] fn f() {{ OsRng }}\n");
            let found = idents(&src);
            if *pattern {
                assert!(found.contains(&"allow".to_owned()), "{name}: {found:?}");
                assert!(found.contains(&"OsRng".to_owned()), "{name}: {found:?}");
            } else {
                assert!(found.is_empty(), "{name}: {found:?}");
            }
        }
    }

    #[test]
    fn a_comment_opened_after_the_shebang_line_hides_nothing_below_it() {
        for (character, pattern, name) in WHITESPACE_CORPUS {
            let src = format!("#!{character}[allow(dead_code)] /*\nfn hidden() {{ OsRng }}\n");
            let found = idents(&src);
            // Rustc whitespace: an attribute, then a comment that hides line 2.
            // Anything else: the first line is a shebang and line 2 is code.
            assert_eq!(
                found.contains(&"OsRng".to_owned()),
                !pattern,
                "{name}: {found:?}"
            );
        }
    }

    #[test]
    fn unicode_spaces_and_direction_marks_split_tokens_like_rustc_or_stay_visible() {
        for (character, pattern, name) in WHITESPACE_CORPUS {
            let src = format!("fn a() {{ OsRng{character}.fill(); }}\n");
            let found = idents(&src);
            // The name is found whatever follows it; a rustc space is skipped,
            // anything else is a one-character token of its own.
            assert!(found.contains(&"OsRng".to_owned()), "{name}: {found:?}");
            let count = tokens(&src).len();
            let skipped = tokens("fn a() { OsRng.fill(); }\n").len();
            assert_eq!(
                count,
                if *pattern { skipped } else { skipped + 1 },
                "{name}"
            );
        }
    }

    #[test]
    fn line_numbers_count_only_the_line_feed() {
        for (character, _, name) in WHITESPACE_CORPUS {
            let src = format!("a{character}b\nc");
            let found = tokens(&src);
            let first_b = found.iter().find(|token| token.ident() == Some("b"));
            let last = found.last().expect("tokens");
            // Only a real line feed moves `b` (and so `c`) down a line; the
            // other corpus characters, whether rustc skips them or not, do not.
            let moved = usize::from(*character == '\n');
            assert_eq!(last.line, 2 + moved, "{name}");
            assert_eq!(first_b.map(|token| token.line), Some(1 + moved), "{name}");
        }
    }

    fn kinds(src: &str) -> Vec<TokenKind> {
        tokens(src).into_iter().map(|token| token.kind).collect()
    }

    fn ident(name: &str) -> TokenKind {
        TokenKind::Ident {
            name: name.into(),
            raw: false,
        }
    }

    #[test]
    fn a_shebang_line_is_blanked_so_it_cannot_open_a_comment() {
        let src = "#!/usr/bin/env pigeon /*\nfn hidden() { OsRng }\n";
        let ids: Vec<Option<String>> = tokens(src)
            .iter()
            .map(|token| token.ident().map(str::to_owned))
            .collect();
        assert!(ids.contains(&Some("OsRng".to_owned())), "{ids:?}");
        let stripped = strip_comments_and_literals(src);
        assert_eq!(stripped.chars().count(), src.chars().count());
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("env") && stripped.contains("hidden"));
        assert!(stripped.starts_with(' ') && stripped.contains('\n'));
        // The same through the comment-only view.
        assert!(strip_comments(src).contains("OsRng"));
    }

    #[test]
    fn inner_attributes_are_not_shebangs() {
        for src in [
            "#![cfg(test)]\nfn a() {}",
            "#! [cfg(test)]\nfn a() {}",
            "#!\n[cfg(test)]\nfn a() {}",
            "#!/*c*/[cfg(test)]\nfn a() {}",
            "#!/* a /* nested */ b */ // line\n[cfg(test)]\nfn a() {}",
            "#!//// not a doc comment\n[cfg(test)]\nfn a() {}",
            "#!/***/[cfg(test)]\nfn a() {}",
            "#!/**/[cfg(test)]\nfn a() {}",
        ] {
            assert_eq!(strip_comments(src).chars().next(), Some('#'), "{src}");
            assert!(strip_comments(src).contains("cfg"), "{src}");
        }
    }

    #[test]
    fn a_doc_comment_after_the_bang_makes_it_a_shebang_like_rustc() {
        for src in [
            "#!/// doc\n[cfg(test)]\nfn a() {}",
            "#!//! doc\n[cfg(test)]\nfn a() {}",
            "#!/** doc */[cfg(test)]\nfn a() {}",
            "#!/*! doc */[cfg(test)]\nfn a() {}",
            "#!/* unterminated\n[cfg(test)]\nfn a() {}",
            "#!",
            "#!x",
        ] {
            // The first line is the shebang and is blanked; a later line stays.
            let stripped = strip_comments(src);
            let first = stripped.lines().next().unwrap_or_default();
            assert!(first.trim().is_empty(), "{src}: {first:?}");
        }
    }

    #[test]
    fn only_the_first_line_and_only_at_the_start_can_be_a_shebang() {
        let later = "fn a() {}\n#!/usr/bin/env x\nfn b() {}\n";
        assert!(strip_comments(later).contains("env"));
        let after_space = " #!/usr/bin/env x\nfn b() {}\n";
        assert!(strip_comments(after_space).contains("env"));
        // A byte order mark is skipped first, like rustc does.
        let bom = "\u{feff}#!/usr/bin/env x /*\nfn b() { OsRng }\n";
        assert!(strip_comments(bom).contains("OsRng"));
        assert!(!strip_comments(bom).contains("env"));
        assert_eq!(strip_comments(bom).chars().count(), bom.chars().count());
    }

    #[test]
    fn strip_keeps_line_count() {
        let src = "a /* b\nc */ d \"e\nf\" g // h\ni";
        let out = strip_comments_and_literals(src);
        assert_eq!(out.lines().count(), src.lines().count());
        assert!(out.contains('a') && out.contains('d') && out.contains('g'));
        assert!(!out.contains('b') && !out.contains('e') && !out.contains('h'));
    }

    #[test]
    fn strip_comments_keeps_literals_and_aligns() {
        let src = "a /* b */ \"c // d\" r#\"e\"# 'f' // g\nh";
        let kept = strip_comments(src);
        let blanked = strip_comments_and_literals(src);
        assert_eq!(kept.chars().count(), src.chars().count());
        assert_eq!(blanked.chars().count(), src.chars().count());
        assert!(kept.contains("\"c // d\"") && kept.contains("r#\"e\"#") && kept.contains("'f'"));
        assert!(!kept.contains('b') && !kept.contains('g'));
    }

    #[test]
    fn strings_are_decoded_only_for_simple_escapes() {
        assert_eq!(
            kinds(r##""a\"b" r#"c"d"# "e\nf""##),
            vec![
                TokenKind::Str(Some("a\"b".into())),
                TokenKind::Str(Some("c\"d".into())),
                TokenKind::Str(None),
            ]
        );
    }

    #[test]
    fn char_literals_do_not_open_strings() {
        // A `"` char literal must not swallow the code after it.
        assert_eq!(
            kinds("'\"' x b'\"' y '\\'' z"),
            vec![
                TokenKind::OtherLiteral,
                ident("x"),
                TokenKind::OtherLiteral,
                ident("y"),
                TokenKind::OtherLiteral,
                ident("z"),
            ]
        );
    }

    #[test]
    fn lifetimes_raw_identifiers_and_numbers() {
        assert_eq!(
            kinds("'a r#mod 1u8 b\"x\" mod"),
            vec![
                TokenKind::Lifetime,
                TokenKind::Ident {
                    name: "mod".into(),
                    raw: true
                },
                TokenKind::OtherLiteral,
                TokenKind::OtherLiteral,
                ident("mod"),
            ]
        );
    }

    #[test]
    fn tokens_carry_lines_and_skip_comments() {
        let found: Vec<Token> = tokens("a\n/* x\ny */ b // c\n\"d\ne\" f");
        let lines: Vec<(Option<&str>, usize)> = found
            .iter()
            .map(|token| (token.ident(), token.line))
            .collect();
        assert_eq!(
            lines,
            vec![(Some("a"), 1), (Some("b"), 3), (None, 4), (Some("f"), 5)]
        );
    }
}
