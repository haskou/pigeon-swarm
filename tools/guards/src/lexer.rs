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
//! The lexer knows comments (nested block comments too), string literals
//! (plain, raw, byte, C), char and byte literals, lifetimes, raw
//! identifiers and numbers; everything else is a one-character punctuation
//! token. It never fails: unterminated input ends the current token.

/// Whether `character` can be part of an identifier (or a number).
#[must_use]
pub fn is_ident_char(character: char) -> bool {
    character == '_' || character.is_alphanumeric()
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
    let chars: Vec<char> = src.chars().collect();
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
        if character.is_whitespace() {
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

#[cfg(test)]
mod tests {
    use super::{Token, TokenKind, strip_comments, strip_comments_and_literals, tokens};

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
