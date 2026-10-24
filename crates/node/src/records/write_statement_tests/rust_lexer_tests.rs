// SPDX-License-Identifier: AGPL-3.0-only
//! The Rust lexer of the row-replacing scan: comments are dropped (nested block
//! comments too), every string literal (plain, raw, byte, C) becomes one
//! [`Token::Text`] with its escapes and line continuations resolved, so a `/*`
//! or `//` inside a string opens no comment, and a `stringify!( ... )` becomes
//! one text (see `stringify_tests`).

use super::scan_error_tests::ScanError;
use super::stringify_tests::fold_stringify;

/// A Rust token as far as the scan needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    /// An identifier, keyword or number.
    Word(String),
    /// The decoded content of one string literal.
    Text(String),
    /// Any other single character.
    Punct(char),
}

struct Lexer {
    characters: Vec<char>,
    at: usize,
}

impl Lexer {
    fn peek(&self, offset: usize) -> Option<char> {
        self.characters.get(self.at + offset).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let character = self.peek(0);
        self.at += usize::from(character.is_some());
        character
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(offset, expected)| self.peek(offset) == Some(expected))
    }

    /// Whether the character here is punctuation that continues the one before
    /// it. A comment start is not: a comment between two characters is a space.
    fn is_joint_punctuation(&self) -> bool {
        let continues = self.peek(0).is_some_and(|character| {
            character.is_ascii_punctuation() && !"()[]{}\"'_".contains(character)
        });
        continues && !self.starts_with("//") && !self.starts_with("/*")
    }

    fn skip_whitespace(&mut self) {
        while self.peek(0).is_some_and(char::is_whitespace) {
            self.at += 1;
        }
    }

    fn skip_line_comment(&mut self) {
        while self.peek(0).is_some_and(|character| character != '\n') {
            self.at += 1;
        }
    }

    /// Rust block comments nest; one that never closes is an error.
    fn skip_block_comment(&mut self) -> Result<(), ScanError> {
        let mut depth = 0_usize;
        loop {
            if self.starts_with("/*") {
                depth += 1;
                self.at += 2;
            } else if self.starts_with("*/") {
                depth -= 1;
                self.at += 2;
                if depth == 0 {
                    return Ok(());
                }
            } else if self.bump().is_none() {
                return Err(ScanError::UnterminatedComment);
            }
        }
    }

    fn read_word(&mut self) -> String {
        let mut word = String::new();
        while let Some(character) = self.peek(0).filter(|c| c.is_alphanumeric() || *c == '_') {
            word.push(character);
            self.at += 1;
        }
        word
    }

    fn read_hex(&mut self, digits: usize) -> Result<u32, ScanError> {
        let mut value = 0;
        for _ in 0..digits {
            let digit = self.bump().and_then(|c| c.to_digit(16));
            value = value * 16 + digit.ok_or(ScanError::BadEscape('x'))?;
        }
        Ok(value)
    }

    /// The character an escape stands for, read after its backslash; `None`
    /// for a line continuation, which takes the break and the next line's
    /// indentation out of the string.
    fn read_escape(&mut self) -> Result<Option<char>, ScanError> {
        let escaped = self.bump().ok_or(ScanError::UnterminatedString)?;
        let decoded = match escaped {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            '0' => '\0',
            '\\' | '"' | '\'' => escaped,
            'x' => {
                char::from(u8::try_from(self.read_hex(2)?).map_err(|_| ScanError::BadEscape('x'))?)
            }
            'u' => {
                if self.bump() != Some('{') {
                    return Err(ScanError::BadEscape('u'));
                }
                let mut value = 0_u32;
                while let Some(character) = self.bump().filter(|c| *c != '}') {
                    if character != '_' {
                        let digit = character.to_digit(16).ok_or(ScanError::BadEscape('u'))?;
                        value = value.checked_mul(16).ok_or(ScanError::BadEscape('u'))? + digit;
                    }
                }
                char::from_u32(value).ok_or(ScanError::BadEscape('u'))?
            }
            '\n' => {
                self.skip_whitespace();
                return Ok(None);
            }
            '\r' if self.peek(0) == Some('\n') => {
                self.skip_whitespace();
                return Ok(None);
            }
            other => return Err(ScanError::BadEscape(other)),
        };
        Ok(Some(decoded))
    }

    /// A string literal after its opening quote.
    fn read_string(&mut self) -> Result<String, ScanError> {
        let mut text = String::new();
        loop {
            match self.bump().ok_or(ScanError::UnterminatedString)? {
                '"' => return Ok(text),
                '\\' => text.extend(self.read_escape()?),
                character => text.push(character),
            }
        }
    }

    /// A raw string after its prefix: `#`s, a quote, the text, a quote and the
    /// same number of `#`s. `None` when the `#`s are a raw identifier (`r#type`).
    fn read_raw_string(&mut self) -> Result<Option<String>, ScanError> {
        let mut hashes = 0;
        while self.peek(0) == Some('#') {
            hashes += 1;
            self.at += 1;
        }
        if self.peek(0) != Some('"') {
            return if hashes == 1 {
                Ok(None)
            } else {
                Err(ScanError::BadRawString)
            };
        }
        self.at += 1;
        let closing: String = std::iter::once('"')
            .chain(std::iter::repeat_n('#', hashes))
            .collect();
        let mut text = String::new();
        while !self.starts_with(&closing) {
            text.push(self.bump().ok_or(ScanError::UnterminatedString)?);
        }
        self.at += closing.chars().count();
        Ok(Some(text))
    }

    /// A `'`: a character literal (`'x'`, `'\n'`, `'"'`) is skipped whole so its
    /// content opens nothing; anything else is a lifetime or a label.
    fn skip_character_or_lifetime(&mut self) -> Result<(), ScanError> {
        if self.peek(1) == Some('\\') {
            self.at += 3;
            loop {
                match self.bump() {
                    Some('\'') => return Ok(()),
                    Some(_) => {}
                    None => return Err(ScanError::UnterminatedCharacter),
                }
            }
        }
        self.at += if self.peek(2) == Some('\'') { 3 } else { 1 };
        Ok(())
    }

    /// A word, or the string it prefixes (`r"`, `r#"`, `b"`, `br"`, `c"`, `cr"`).
    fn read_word_or_prefixed_string(&mut self) -> Result<Token, ScanError> {
        let word = self.read_word();
        let raw_prefix = matches!(word.as_str(), "r" | "br" | "cr");
        let plain_prefix = matches!(word.as_str(), "b" | "c");
        if plain_prefix && self.peek(0) == Some('"') {
            self.at += 1;
            return Ok(Token::Text(self.read_string()?));
        }
        if raw_prefix && matches!(self.peek(0), Some('"' | '#')) {
            return match self.read_raw_string()? {
                Some(text) => Ok(Token::Text(text)),
                None => Ok(Token::Word(self.read_word())),
            };
        }
        Ok(Token::Word(word))
    }
}

/// Reads Rust `source` into tokens: comments are dropped, string literals are
/// decoded and `stringify!( ... )` becomes one string. Anything unterminated is
/// an error.
pub(super) fn lex(source: &str) -> Result<Vec<Token>, ScanError> {
    let mut lexer = Lexer {
        characters: source.chars().collect(),
        at: 0,
    };
    let mut tokens = Vec::new();
    // For each token, whether it is a punctuation character that the next
    // character continues without a space (`-` in `--`): the macro prints such
    // a pair joined and any other pair apart.
    let mut joints: Vec<bool> = Vec::new();
    while let Some(character) = lexer.peek(0) {
        if character.is_whitespace() {
            lexer.at += 1;
        } else if lexer.starts_with("//") {
            lexer.skip_line_comment();
        } else if lexer.starts_with("/*") {
            lexer.skip_block_comment()?;
        } else if character == '"' {
            lexer.at += 1;
            tokens.push(Token::Text(lexer.read_string()?));
        } else if character == '\'' {
            lexer.skip_character_or_lifetime()?;
        } else if character.is_alphanumeric() || character == '_' {
            tokens.push(lexer.read_word_or_prefixed_string()?);
        } else {
            joints.resize(tokens.len(), false);
            tokens.push(Token::Punct(character));
            lexer.at += 1;
            joints.push(lexer.is_joint_punctuation());
        }
    }
    joints.resize(tokens.len(), false);
    fold_stringify(&tokens, &joints)
}

#[test]
fn a_string_line_continuation_joins_the_text_and_an_escaped_backslash_does_not() {
    // Two backslashes are one escaped backslash, so the break after them is a
    // plain break and is kept.
    assert_eq!(
        lex("\"a\\\\\nor replace\""),
        Ok(vec![Token::Text("a\\\nor replace".to_owned())])
    );
    assert_eq!(
        lex("\"a \\\n    b\""),
        Ok(vec![Token::Text("a b".to_owned())])
    );
}

#[test]
fn the_lexer_decodes_every_kind_of_string_and_drops_comments() {
    let source = "
        // line \"comment\"
        /* block /* nested */ \"still comment\" */
        let plain = \"a\\x41\\u{1F600}\\t\";
        let raw = r##\"x\"#y\"##;
        let bytes = b\"z\";
        let c_string = c\"w\";
        let quote = '\"';
        let escaped_quote = '\\'';
        let r#type = 1;
    ";
    let texts: Vec<String> = lex(source)
        .unwrap()
        .into_iter()
        .filter_map(|token| match token {
            Token::Text(text) => Some(text),
            Token::Word(_) | Token::Punct(_) => None,
        })
        .collect();
    assert_eq!(texts, ["aA\u{1F600}\t", "x\"#y", "z", "w"]);
}

#[test]
fn the_lexer_refuses_a_source_it_cannot_read() {
    assert_eq!(lex("/* open"), Err(ScanError::UnterminatedComment));
    assert_eq!(lex("/* /* */"), Err(ScanError::UnterminatedComment));
    assert_eq!(lex("let a = \"open"), Err(ScanError::UnterminatedString));
    assert_eq!(lex("let a = \"open\\"), Err(ScanError::UnterminatedString));
    assert_eq!(
        lex("let a = r#\"open\""),
        Err(ScanError::UnterminatedString)
    );
    assert_eq!(lex("let a = r##x"), Err(ScanError::BadRawString));
    assert_eq!(lex("let a = '\\n"), Err(ScanError::UnterminatedCharacter));
    assert_eq!(lex("let a = \"\\q\""), Err(ScanError::BadEscape('q')));
    assert_eq!(
        lex("let a = \"\\u{110000}\""),
        Err(ScanError::BadEscape('u'))
    );
    assert_eq!(lex("let a = \"\\xZZ\""), Err(ScanError::BadEscape('x')));
    assert!(lex("execute(\"INSERT OR REPLACE").is_err());
}
