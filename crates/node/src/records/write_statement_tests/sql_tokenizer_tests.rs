// SPDX-License-Identifier: AGPL-3.0-only
//! The SQL tokenizer of the row-replacing scan. It reads SQL text the way
//! SQLite does: `--` runs to the end of the line, `/* ... */` is a space,
//! `'...'`, `"..."` and `` `...` `` are one quoted token, and so is `[...]`. A
//! `{...}` format placeholder stands for any word.
//!
//! The reader is a loop over [`step`], one token or one skipped span at a time,
//! so that `sql_reading_tests` can start it at any index and see where a step
//! jumped over a construct that closes.

/// A token of SQL text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SqlToken {
    /// A lowercase word.
    Word(String),
    /// A `{...}` format placeholder: it can be any word.
    Placeholder,
    /// A quoted name or string, or punctuation: it breaks a run of words.
    Other,
}

/// Where a reader goes on when the text is cut off before the closer of a
/// comment, a quoted or bracketed name or a placeholder that closes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CutOff {
    /// The index just after the opener.
    pub(super) at: usize,
    /// The one token that the opener alone makes: it is a placeholder for `{`
    /// (it can still be a word of a statement), anything else breaks a run.
    pub(super) opener: SqlToken,
}

/// What the reader does at one index of the text.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Step {
    /// The token read, `None` for white space and for a comment.
    pub(super) token: Option<SqlToken>,
    /// The index where the next step starts. Always past the step's own index.
    pub(super) next: usize,
    /// For a step that jumped over something that closes: how a text cut off
    /// before the closer reads on. `None` for every other step.
    pub(super) cut_off: Option<CutOff>,
    /// For a step over a pair of characters that a cut can fall between, the
    /// token that the first one makes alone when the text ends there. A `{{`
    /// is one escaped brace, and a lone `{` is a placeholder.
    pub(super) split_pair: Option<SqlToken>,
}

/// The index after the closing `quote` of the quoted token that starts at
/// `start`; a doubled quote is an escaped one. `None` when it never closes.
fn quoted_end(characters: &[char], start: usize) -> Option<usize> {
    let quote = characters[start];
    let mut at = start + 1;
    while at < characters.len() {
        if characters[at] == quote {
            if characters.get(at + 1) == Some(&quote) {
                at += 1;
            } else {
                return Some(at + 1);
            }
        }
        at += 1;
    }
    None
}

/// The index after the first `*/` at or past `from`.
fn block_comment_end(characters: &[char], from: usize) -> Option<usize> {
    (from..characters.len().saturating_sub(1))
        .find(|&at| characters[at] == '*' && characters[at + 1] == '/')
        .map(|at| at + 2)
}

/// A step that reads `token` and goes on at `next`.
fn read(token: SqlToken, next: usize) -> Step {
    Step {
        token: Some(token),
        next,
        cut_off: None,
        split_pair: None,
    }
}

/// A step over something that is a space.
fn skip(next: usize) -> Step {
    Step {
        token: None,
        next,
        cut_off: None,
        split_pair: None,
    }
}

/// The step at index `at` of `characters` (which must be inside it). Text that
/// opens a comment or a quote it never closes is read as plain words from
/// there on: a statement must not hide behind a stray `/*` or `'`, and the
/// wrong reading only costs a false alarm. With `placeholders` (the text of a
/// Rust literal) a `{...}` is a [`SqlToken::Placeholder`]; in a SQL file a `{`
/// is no placeholder and is [`SqlToken::Other`].
pub(super) fn step(characters: &[char], at: usize, placeholders: bool) -> Step {
    let character = characters[at];
    let next = characters.get(at + 1).copied();
    match (character, next) {
        ('-', Some('-')) => {
            let line_end = characters[at..].iter().position(|c| *c == '\n');
            skip(line_end.map_or(characters.len(), |length| at + length))
        }
        ('/', Some('*')) => match block_comment_end(characters, at + 2) {
            Some(end) => Step {
                token: None,
                next: end,
                cut_off: Some(CutOff {
                    at: at + 2,
                    opener: SqlToken::Other,
                }),
                split_pair: None,
            },
            None => read(SqlToken::Other, at + 2),
        },
        ('\'' | '"' | '`', _) => match quoted_end(characters, at) {
            Some(end) => Step {
                token: Some(SqlToken::Other),
                next: end,
                cut_off: Some(CutOff {
                    at: at + 1,
                    opener: SqlToken::Other,
                }),
                split_pair: None,
            },
            None => read(SqlToken::Other, at + 1),
        },
        ('[', _) => match characters[at..].iter().position(|c| *c == ']') {
            // SQLite also quotes a name in brackets: `[--]` is one name.
            Some(close) => Step {
                token: Some(SqlToken::Other),
                next: at + close + 1,
                cut_off: Some(CutOff {
                    at: at + 1,
                    opener: SqlToken::Other,
                }),
                split_pair: None,
            },
            None => read(SqlToken::Other, at + 1),
        },
        ('{', Some('{')) if placeholders => Step {
            split_pair: Some(SqlToken::Placeholder),
            ..read(SqlToken::Other, at + 2)
        },
        ('{', _) if placeholders => {
            // A brace that never closes is one placeholder, not the end of the
            // text: what follows it must not hide.
            match characters[at..].iter().position(|c| *c == '}') {
                Some(close) => Step {
                    token: Some(SqlToken::Placeholder),
                    next: at + close + 1,
                    cut_off: Some(CutOff {
                        at: at + 1,
                        opener: SqlToken::Placeholder,
                    }),
                    split_pair: None,
                },
                None => read(SqlToken::Placeholder, at + 1),
            }
        }
        _ if character.is_alphanumeric() || character == '_' => {
            let length = characters[at..]
                .iter()
                .take_while(|c| c.is_alphanumeric() || **c == '_')
                .count();
            let word: String = characters[at..at + length].iter().collect();
            read(SqlToken::Word(word.to_lowercase()), at + length)
        }
        _ if character.is_whitespace() => {
            let length = characters[at..]
                .iter()
                .take_while(|c| c.is_whitespace())
                .count();
            skip(at + length)
        }
        _ => read(SqlToken::Other, at + 1),
    }
}

/// Reads SQL `text` into tokens from its first character.
pub(super) fn sql_tokens(text: &str, placeholders: bool) -> Vec<SqlToken> {
    let characters: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        let step = step(&characters, at, placeholders);
        tokens.extend(step.token);
        at = step.next;
    }
    tokens
}

/// Whether `tokens` contain the words of `statement` in a row. A placeholder
/// matches any word, but a run of placeholders alone is not a statement.
pub(super) fn contains_statement(tokens: &[SqlToken], statement: &str) -> bool {
    let words: Vec<&str> = statement.split(' ').collect();
    tokens.windows(words.len()).any(|window| {
        let every_position_matches = window.iter().zip(&words).all(|(token, word)| match token {
            SqlToken::Word(found) => found == word,
            SqlToken::Placeholder => true,
            SqlToken::Other => false,
        });
        every_position_matches
            && window
                .iter()
                .any(|token| matches!(token, SqlToken::Word(_)))
    })
}

#[test]
fn sql_reads_comments_and_quotes_as_sqlite_does() {
    let words = |text: &str| -> Vec<String> {
        sql_tokens(text, true)
            .into_iter()
            .filter_map(|token| match token {
                SqlToken::Word(word) => Some(word),
                SqlToken::Placeholder | SqlToken::Other => None,
            })
            .collect()
    };
    assert_eq!(words("a -- b\nc"), ["a", "c"]);
    assert_eq!(words("a/* b */c"), ["a", "c"]);
    assert_eq!(words("a '--' b"), ["a", "b"]);
    assert_eq!(words("a '/*' b '*/' c"), ["a", "b", "c"]);
    assert_eq!(words("a 'it''s -- still quoted' b"), ["a", "b"]);
    assert_eq!(words("a [--] b"), ["a", "b"]);
    assert_eq!(words("a ['] b"), ["a", "b"]);
    assert_eq!(words("a [/*] b [*/] c"), ["a", "b", "c"]);
    assert_eq!(words("a `--` b `/*` c"), ["a", "b", "c"]);
    // Opened and never closed: read as words, not hidden.
    assert_eq!(words("a /* b"), ["a", "b"]);
    assert_eq!(words("a ' b"), ["a", "b"]);
    assert_eq!(words("a [ b"), ["a", "b"]);
    assert_eq!(words("a ` b"), ["a", "b"]);
}

#[test]
fn a_run_of_placeholders_is_not_a_statement() {
    let placeholders = [SqlToken::Placeholder, SqlToken::Placeholder];
    assert!(!contains_statement(&placeholders, "or replace"));
}

#[test]
fn a_closed_comment_or_quote_names_the_index_where_a_cut_off_reader_goes_on() {
    let characters = |text: &str| text.chars().collect::<Vec<char>>();
    let cut_off = |text: &str| {
        step(&characters(text), 0, true)
            .cut_off
            .map(|cut_off| (cut_off.at, cut_off.opener))
    };
    assert_eq!(cut_off("/* x */"), Some((2, SqlToken::Other)));
    assert_eq!(cut_off("'x'"), Some((1, SqlToken::Other)));
    assert_eq!(cut_off("\"x\""), Some((1, SqlToken::Other)));
    assert_eq!(cut_off("`x`"), Some((1, SqlToken::Other)));
    assert_eq!(cut_off("[x]"), Some((1, SqlToken::Other)));
    // A placeholder cut off from its brace is still a word.
    assert_eq!(cut_off("{x}"), Some((1, SqlToken::Placeholder)));
    // Nothing closes, or nothing could be cut off from its closer.
    for text in ["/* x", "'x", "[x", "{x", "{{x}}", "-- x\n", "word", " "] {
        assert_eq!(cut_off(text), None, "{text}");
    }
}

#[test]
fn every_step_moves_forward() {
    for text in [
        "-- x", "--", "/*", "/**/", "'", "''", "[", "[]", "{", "{{", "{}", "é", "\n",
    ] {
        let characters: Vec<char> = text.chars().collect();
        let mut at = 0;
        while at < characters.len() {
            let next = step(&characters, at, true).next;
            assert!(next > at, "{text:?} stands still at {at}");
            at = next;
        }
    }
}
