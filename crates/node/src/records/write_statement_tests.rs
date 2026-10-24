// SPDX-License-Identifier: AGPL-3.0-only
//! PS-390 review, PS-381, PS-398: no record store replaces a row by deleting it
//! first.
//!
//! The `AFTER DELETE` trigger on `identity_docs` frees the admitted place of its
//! account (`identity_doc::admitted`). `INSERT OR REPLACE` and `REPLACE INTO`
//! remove the old row as part of the statement, and SQLite runs delete triggers
//! for that only when `recursive_triggers` is on, which it is not. A write of
//! the records of this module that used them would skip the trigger and leave
//! the counter and the table disagreeing. The stores write with
//! `INSERT ... ON CONFLICT DO UPDATE` (`versioned::write`), which is an update
//! of the row and not a delete.
//!
//! The scan reads every non-test source file under `records/`, found from the
//! directory, so a new store is covered without a list to update. It works in
//! two layers, because a text search cannot tell a comment from a string:
//!
//! 1. [`lex`] reads the Rust source into tokens. Comments are dropped (nested
//!    block comments too); every string literal (plain, raw, byte, C) becomes
//!    one [`Token::Text`] with its escapes and line continuations resolved, so
//!    a `/*` or `//` inside a string opens no comment. The bare tokens inside
//!    `stringify!( ... )` become one [`Token::Text`] too, written the way the
//!    macro writes them, because they are a string at run time.
//! 2. [`sql_tokens`] reads SQL text the way SQLite does: `--` runs to the end
//!    of the line, `/* ... */` is a space, `'...'`, `"..."` and `` `...` `` are
//!    one quoted token, and so is `[...]`. A `{...}` format placeholder stands
//!    for any word.
//!
//! The literals of one Rust statement (the tokens between two of `;`, `{` and
//! `}`) are read as SQL so that `concat!`, `format!`, `.join(...)` and a plain
//! split over several literals all end up as one text. To stay linear in the
//! number of literals (PS-423; trying every run of adjacent ones was cubic and
//! took 134 s for 600), the texts tried per statement are: each literal alone,
//! the whole statement joined, and for every literal the run of the
//! [`LITERAL_WINDOW`] literals that start there, each joined with nothing and
//! with a space. A run that starts at every literal is what lets a later
//! literal be read without an earlier one that opened a comment or a quote
//! (`run("x/*", "UPDATE OR/*", "*/REPLACE ...")`). The oracle test
//! `the_linear_scan_finds_what_the_exhaustive_scan_finds` shows that for every
//! planted case this finds the same as trying every run.
//!
//! `include_str!`, `include_bytes!` and `include!` are followed: the path is
//! resolved from the file that holds the call, a path that is not one literal,
//! that does not exist, or that leaves the crate is an error, and the file is
//! scanned (as SQL text, or as Rust for `include!`).
//!
//! What it does not do (it needs a compiler to evaluate it), each with a
//! fixture in `KNOWN_LIMITS` that fails when the limit is lifted:
//!
//! - a statement split over two Rust statements, such as two `const` strings
//!   that a function joins;
//! - a statement of more than [`LITERAL_WINDOW`] literals hidden behind an
//!   earlier literal that opens a comment or a quote;
//! - bare tokens a user-defined macro turns into a string;
//! - an include macro under another name (`use std::include_str as inc;`).
//!
//! The unit-of-work rule in the module docs of `versioned` keeps every write
//! behind one helper; this scan is the net under it.
//!
//! The files exempt by name (`*_tests.rs`, `fixtures.rs`, `test_support.rs`) are
//! each checked to be declared under `#[cfg(test)]`: by every `mod` declaration
//! that resolves to them, found from all the module files under `records/`, with
//! `#[path = "..."]` followed.

use std::fs;
use std::path::{Path, PathBuf};

/// The statements that replace a row by deleting it, as lowercase SQL words.
/// `or replace` is the statement form (`INSERT OR REPLACE`, `UPDATE OR
/// REPLACE`) and the column or table constraint form is `on conflict replace`;
/// `replace into` is the short statement.
const REPLACING_STATEMENTS: [&str; 3] = ["or replace", "replace into", "on conflict replace"];

/// Why a source could not be read. The scan stops on any of them: a file it
/// cannot read is a file it cannot vouch for.
#[derive(Debug, PartialEq, Eq)]
enum ScanError {
    UnterminatedComment,
    UnterminatedString,
    UnterminatedCharacter,
    BadEscape(char),
    BadRawString,
    /// A `stringify!(` whose closing bracket is missing.
    UnbalancedMacro,
    /// The exempt file at this path is declared nowhere.
    ModuleNotDeclared(String),
    /// A `#[path]` the scan cannot resolve: `cfg_attr`, a second one, or one
    /// inside an inline module.
    PathAttributeNotModelled(String),
    /// An `include_str!`/`include_bytes!`/`include!` whose argument is not one
    /// string literal.
    IncludePathNotALiteral,
    /// An included file that cannot be read, with its path as written.
    IncludedFileUnreadable(String),
    /// An included file that is not inside the crate, with its path as written.
    IncludedFileOutsideCrate(String),
    /// `include!` files that include each other more deeply than the cap.
    IncludeTooDeep,
}

/// A Rust token as far as the scan needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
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
fn lex(source: &str) -> Result<Vec<Token>, ScanError> {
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

/// The text `stringify!` makes of the bare `tokens` between its brackets, with
/// `joints` as [`lex`] records them: the words apart, a punctuation character
/// joined to the next one only when the source had them joined (`--` is a SQL
/// comment, `- -` is two minus signs, and the macro prints each as written),
/// and a string literal with its quotes.
fn stringified(tokens: &[Token], joints: &[bool]) -> String {
    let mut text = String::new();
    for (token, joint) in tokens.iter().zip(joints) {
        match token {
            Token::Word(word) => text.extend([" ", word, " "]),
            Token::Text(literal) => text.extend([" ", &format!("{literal:?}"), " "]),
            Token::Punct(character) => {
                text.push(*character);
                if !joint {
                    text.push(' ');
                }
            }
        }
    }
    text
}

/// The index after the bracket that closes the one at `tokens[open]`.
fn bracket_end(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0_usize;
    for (at, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Token::Punct('(' | '[' | '{') => depth += 1,
            Token::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            Token::Word(_) | Token::Text(_) | Token::Punct(_) => {}
        }
    }
    None
}

/// Replaces every `stringify!( ... )` by one [`Token::Text`]: its bare tokens
/// are a string at run time, so `stringify!(INSERT OR REPLACE INTO t)` is a
/// statement even though no string literal holds it.
fn fold_stringify(tokens: &[Token], joints: &[bool]) -> Result<Vec<Token>, ScanError> {
    let mut folded = Vec::with_capacity(tokens.len());
    let mut at = 0;
    while at < tokens.len() {
        let opens_macro = matches!(
            &tokens[at..],
            [Token::Word(name), Token::Punct('!'), Token::Punct('(' | '[' | '{'), ..]
                if name == "stringify"
        );
        if opens_macro {
            let end = bracket_end(tokens, at + 2).ok_or(ScanError::UnbalancedMacro)?;
            let inside = at + 3..end - 1;
            folded.push(Token::Text(stringified(
                &tokens[inside.clone()],
                &joints[inside],
            )));
            at = end;
        } else {
            folded.push(tokens[at].clone());
            at += 1;
        }
    }
    Ok(folded)
}

/// A token of SQL text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    /// A lowercase word.
    Word(String),
    /// A `{...}` format placeholder: it can be any word.
    Placeholder,
    /// A quoted name or string, or punctuation: it breaks a run of words.
    Other,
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

/// Reads SQL `text` into tokens the way SQLite does: `--` runs to the end of
/// the line, a block comment is a space between the words around it, quoted text
/// is one token. Text that opens a comment or a quote it never closes is read
/// as plain words from there on: a statement must not hide behind a stray `/*`
/// or `'`, and the wrong reading only costs a false alarm. With `placeholders`
/// (the text of a Rust literal) a `{...}` is a [`SqlToken::Placeholder`]; in a
/// SQL file a `{` is no placeholder and is [`SqlToken::Other`].
fn sql_tokens(text: &str, placeholders: bool) -> Vec<SqlToken> {
    let characters: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        let character = characters[at];
        let next = characters.get(at + 1).copied();
        match (character, next) {
            ('-', Some('-')) => {
                while characters.get(at).is_some_and(|c| *c != '\n') {
                    at += 1;
                }
            }
            ('/', Some('*')) => {
                if let Some(end) = block_comment_end(&characters, at + 2) {
                    at = end;
                } else {
                    tokens.push(SqlToken::Other);
                    at += 2;
                }
            }
            ('\'' | '"' | '`', _) => {
                tokens.push(SqlToken::Other);
                at = quoted_end(&characters, at).unwrap_or(at + 1);
            }
            ('[', _) => {
                // SQLite also quotes a name in brackets: `[--]` is one name.
                tokens.push(SqlToken::Other);
                at = characters[at..]
                    .iter()
                    .position(|c| *c == ']')
                    .map_or(at + 1, |close| at + close + 1);
            }
            ('{', Some('{')) if placeholders => {
                tokens.push(SqlToken::Other);
                at += 2;
            }
            ('{', _) if placeholders => {
                // A brace that never closes is one placeholder, not the end of
                // the text: what follows it must not hide.
                tokens.push(SqlToken::Placeholder);
                at = characters[at..]
                    .iter()
                    .position(|c| *c == '}')
                    .map_or(at + 1, |close| at + close + 1);
            }
            _ if character.is_alphanumeric() || character == '_' => {
                let start = at;
                while characters
                    .get(at)
                    .is_some_and(|c| c.is_alphanumeric() || *c == '_')
                {
                    at += 1;
                }
                let word: String = characters[start..at].iter().collect();
                tokens.push(SqlToken::Word(word.to_lowercase()));
            }
            _ if character.is_whitespace() => at += 1,
            _ => {
                tokens.push(SqlToken::Other);
                at += 1;
            }
        }
    }
    tokens
}

/// Whether `tokens` contain the words of `statement` in a row. A placeholder
/// matches any word, but a run of placeholders alone is not a statement.
fn contains_statement(tokens: &[SqlToken], statement: &str) -> bool {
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

/// The string literals of every Rust statement of `tokens`, in order. A
/// statement ends at `;`, `{` or `}`: the arguments of one `format!`, `concat!`
/// or `.join(...)` call are inside one.
fn literals_per_statement(tokens: &[Token]) -> Vec<Vec<&str>> {
    let mut statements = vec![Vec::new()];
    for token in tokens {
        match token {
            Token::Text(text) => {
                if let Some(current) = statements.last_mut() {
                    current.push(text.as_str());
                }
            }
            Token::Punct(';' | '{' | '}') => statements.push(Vec::new()),
            Token::Word(_) | Token::Punct(_) => {}
        }
    }
    statements
}

/// How many adjacent literals one run of the scan joins. A replacing statement
/// is a few words, so a run this long holds any real one; a longer run only
/// costs time (PS-423: every run of every length was cubic). Not a spec value:
/// a bound of this scan alone.
const LITERAL_WINDOW: usize = 16;

/// Adds to `found` every replacing statement in the SQL `text`.
fn add_statements(text: &str, placeholders: bool, found: &mut Vec<&'static str>) {
    let tokens = sql_tokens(text, placeholders);
    for statement in REPLACING_STATEMENTS {
        if !found.contains(&statement) && contains_statement(&tokens, statement) {
            found.push(statement);
        }
    }
}

/// Adds to `found` every replacing statement the adjacent `literals` of one
/// Rust statement can make: each alone, each run of [`LITERAL_WINDOW`] from
/// every literal, and all of them, the runs joined with nothing (a word split
/// over two literals) and with a space (two words in two literals). The number
/// of texts read is a few per literal, each of bounded length, so the scan is
/// linear in the number of literals.
fn add_literal_statements(literals: &[&str], found: &mut Vec<&'static str>) {
    let mut add_run = |run: &[&str]| {
        for separator in ["", " "] {
            add_statements(&run.join(separator), true, found);
        }
    };
    for start in 0..literals.len() {
        add_run(&literals[start..=start]);
        let end = (start + LITERAL_WINDOW).min(literals.len());
        if end > start + 1 {
            add_run(&literals[start..end]);
        }
    }
    if literals.len() > LITERAL_WINDOW {
        add_run(literals);
    }
}

/// The replacing statements the string literals of `tokens` make.
fn statements_in_tokens(tokens: &[Token]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for literals in literals_per_statement(tokens) {
        add_literal_statements(&literals, &mut found);
    }
    found
}

/// The replacing statements that Rust `source` contains, read from its own
/// literals. Files it includes are not followed here: see [`scan_file`].
fn replacing_statements(source: &str) -> Result<Vec<&'static str>, ScanError> {
    Ok(statements_in_tokens(&lex(source)?))
}

/// What a file pulls in at compile time.
#[derive(Debug, PartialEq, Eq)]
enum Inclusion {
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

/// Adds to `found` every replacing statement in the Rust file at `path`
/// (a canonical path inside the canonical `crate_root`) and in the files it
/// includes.
fn scan_file(
    path: &Path,
    crate_root: &Path,
    depth: usize,
    found: &mut Vec<&'static str>,
) -> Result<(), ScanError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ScanError::IncludeTooDeep);
    }
    let source = fs::read_to_string(path)
        .map_err(|_| ScanError::IncludedFileUnreadable(path.display().to_string()))?;
    let tokens = lex(&source)?;
    for statement in statements_in_tokens(&tokens) {
        if !found.contains(&statement) {
            found.push(statement);
        }
    }
    for inclusion in inclusions(&tokens)? {
        match inclusion {
            Inclusion::Data(name) => {
                let file = included_file(path, &name, crate_root)?;
                let text = fs::read_to_string(&file)
                    .map_err(|_| ScanError::IncludedFileUnreadable(name))?;
                add_statements(&text, false, found);
            }
            Inclusion::Rust(name) => {
                let file = included_file(path, &name, crate_root)?;
                scan_file(&file, crate_root, depth + 1, found)?;
            }
        }
    }
    Ok(())
}

/// The replacing statements in the Rust file at `path` and in what it includes.
fn replacing_statements_of_file(
    path: &Path,
    crate_root: &Path,
) -> Result<Vec<&'static str>, ScanError> {
    let root = fs::canonicalize(crate_root)
        .map_err(|_| ScanError::IncludedFileUnreadable(crate_root.display().to_string()))?;
    let file = fs::canonicalize(path)
        .map_err(|_| ScanError::IncludedFileUnreadable(path.display().to_string()))?;
    let mut found = Vec::new();
    scan_file(&file, &root, 0, &mut found)?;
    Ok(found)
}

/// Whether a file is test code: the scan is about what the node runs.
fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with("_tests.rs") || name == "fixtures.rs" || name == "test_support.rs"
}

/// A `mod <name>;` declaration: a module that lives in a file.
#[derive(Debug, PartialEq, Eq)]
struct ModuleDeclaration {
    name: String,
    /// The `#[path = "..."]` attribute, if the declaration has one.
    path: Option<String>,
    /// The names of the inline modules around it, outermost first.
    inline_modules: Vec<String>,
    /// Whether the declaration, or an inline module around it, has exactly
    /// `#[cfg(test)]`. `all(test, ..)`, `any(test, ..)` and `not(test)` do not
    /// count: only a bare `cfg(test)` keeps the module out of every non-test
    /// build.
    under_cfg_test: bool,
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
fn module_declarations(source: &str) -> Result<Vec<ModuleDeclaration>, ScanError> {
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

/// The files that the `declaration` made in the module file `file` can mean,
/// as paths that need not exist. Without `#[path]` they are `<name>.rs` and
/// `<name>/mod.rs` in the module's directory: the one of `file` when it is a
/// `mod.rs`, else the one named after it, then the inline modules around the
/// declaration. With `#[path]` the file is named from the directory of `file`;
/// inside an inline module the rule differs, so it is refused.
fn declared_files(file: &Path, declaration: &ModuleDeclaration) -> Result<Vec<PathBuf>, ScanError> {
    let directory = file.parent().unwrap_or(Path::new(""));
    if let Some(path) = &declaration.path {
        if !declaration.inline_modules.is_empty() {
            return Err(ScanError::PathAttributeNotModelled(
                declaration.name.clone(),
            ));
        }
        return Ok(vec![directory.join(path)]);
    }
    let mut module_directory = directory.to_path_buf();
    if file.file_name().is_none_or(|name| name != "mod.rs") {
        module_directory.extend(file.file_stem());
    }
    module_directory.extend(&declaration.inline_modules);
    Ok(vec![
        module_directory.join(format!("{}.rs", declaration.name)),
        module_directory.join(&declaration.name).join("mod.rs"),
    ])
}

/// Whether each declaration that resolves to `target` (a canonical path) is
/// under `#[cfg(test)]`, over the module `files`. Empty when none does.
fn declarations_of_file(files: &[PathBuf], target: &Path) -> Result<Vec<bool>, ScanError> {
    let mut found = Vec::new();
    for file in files {
        let source = fs::read_to_string(file)
            .map_err(|_| ScanError::IncludedFileUnreadable(file.display().to_string()))?;
        for declaration in module_declarations(&source)? {
            let means_target = declared_files(file, &declaration)?
                .into_iter()
                .filter_map(|candidate| fs::canonicalize(candidate).ok())
                .any(|candidate| candidate == target);
            if means_target {
                found.push(declaration.under_cfg_test);
            }
        }
    }
    if found.is_empty() {
        return Err(ScanError::ModuleNotDeclared(target.display().to_string()));
    }
    Ok(found)
}

fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The file that declares the modules of `records/`: `records.rs` or
/// `records/mod.rs`.
fn records_root_file() -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let sibling = source.join("records.rs");
    if sibling.exists() {
        sibling
    } else {
        source.join("records/mod.rs")
    }
}

fn record_sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/records");
    let mut sources = Vec::new();
    rust_sources(&root, &mut sources);
    sources
}

/// Source text that must be found to hold a replacing statement, with the
/// statement it must name. Every normalising step of the scan (comments,
/// continuations, quotes, joining) has a case here where the text it strips
/// sits inside a string.
const PLANTED_REPLACING: &[(&str, &str)] = &[
    // The plain forms.
    (
        r#"execute("INSERT OR REPLACE INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("insert or replace into identity_docs values (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("REPLACE INTO identity_docs VALUES (1)", [])"#,
        "replace into",
    ),
    // Spaces, tabs and line breaks between the words.
    (
        r#"execute("INSERT  OR   REPLACE INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        "execute(\"replace\tinto identity_docs values (1)\", [])",
        "replace into",
    ),
    (
        "execute(\"INSERT OR\n     REPLACE INTO identity_docs VALUES (1)\", [])",
        "or replace",
    ),
    // A string line continuation (a backslash before the break) in the source,
    // as rustfmt leaves a long statement.
    (
        "execute(\"INSERT OR \\\n                   REPLACE \\\n                   INTO identity_docs VALUES (1)\", [])",
        "or replace",
    ),
    (
        "execute(\"UPDATE OR \\\n                   REPLACE identity_docs SET format = 1\", [])",
        "or replace",
    ),
    // The constraint form, in a table or a column definition.
    (
        r#"execute("CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE)", [])"#,
        "on conflict replace",
    ),
    (
        "execute(\"CREATE TABLE t (a BLOB, PRIMARY KEY (a) ON CONFLICT \\\n                   REPLACE)\", [])",
        "on conflict replace",
    ),
    // SQL block comments between the words.
    (
        r#"execute("INSERT OR/**/REPLACE/**/INTO identity_docs VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("INSERT /* the old row */ OR /* goes */ REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    // A `/*` inside a string opens no comment for Rust: the statement after a
    // glob is still code, and an unterminated `/*` hides nothing.
    (
        r#"let glob = "records/*.rs"; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (r#"execute("SELECT 1 /* OR REPLACE", [])"#, "or replace"),
    // PS-398: a `/*` in an earlier literal of the same call, then a comment
    // split inside the statement.
    (
        r#"run("records/*.rs", "UPDATE OR/**/REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("records/*.rs", "UPDATE OR /* x */ REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("x/*", "UPDATE OR/*", "*/REPLACE t SET a = 1")"#,
        "or replace",
    ),
    (
        r#"run("a /*", "INSERT OR REPLACE INTO t VALUES (1)", "*/ b")"#,
        "or replace",
    ),
    // PS-398: the statement built by `concat!`, `format!`, `join` or split over
    // several literals, with the cut inside or between the words.
    (
        r#"execute(concat!("INSERT OR ", "REPLACE INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(concat!("INSERT O", "R REPLACE INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(concat!("INSERT OR", "REPLACE INTO t"), [])"#,
        "replace into",
    ),
    (
        r#"execute(&format!("INSERT OR {} INTO t VALUES (1)", "REPLACE"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&format!("INSERT {verb} INTO t", verb = "OR REPLACE"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&format!("INSERT OR {kind} INTO t VALUES (1)"), [])"#,
        "or replace",
    ),
    (
        r#"execute(&["INSERT OR", "REPLACE INTO t"].join(" "), [])"#,
        "or replace",
    ),
    // PS-398: SQL `--` comments between the words, with the break written as an
    // escape or in the literal, and a raw or byte string.
    (
        r#"execute("INSERT OR -- the old row\n REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        "execute(\"INSERT OR -- the old row\n REPLACE INTO t VALUES (1)\", [])",
        "or replace",
    ),
    (
        r#"execute("ON CONFLICT --x
        REPLACE", [])"#,
        "on conflict replace",
    ),
    (
        r##"execute(r#"INSERT OR REPLACE INTO t"#, [])"##,
        "or replace",
    ),
    (r#"execute(b"INSERT OR REPLACE INTO t", [])"#, "or replace"),
    // PS-398: the stripped token inside a string. A `--` or a `/*` in a SQL
    // quote opens no comment; a `//` or a `/*` in a Rust string opens none.
    (
        r#"execute("SELECT '--' FROM t; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT '/*' FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT '*/'", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [--]; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [']; INSERT OR REPLACE INTO t VALUES ('x')", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT `--` FROM t; INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT `/*` FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT `*/`", [])"#,
        "or replace",
    ),
    (
        r#"execute("SELECT [/*] FROM t; INSERT OR REPLACE INTO t VALUES (1); SELECT [*/]", [])"#,
        "or replace",
    ),
    (
        r#"let url = "http://example"; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"let open = "/*"; execute("INSERT OR REPLACE INTO t VALUES (1)", []); let close = "*/";"#,
        "or replace",
    ),
    (
        r##"let raw = r#"say "hi" // not a comment"#; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"##,
        "or replace",
    ),
    (
        r#"let quote = '"'; execute("INSERT OR REPLACE INTO t VALUES (1)", [])"#,
        "or replace",
    ),
    (
        r#"fn run<'a>(sql: &'a str) { execute("INSERT OR REPLACE INTO t VALUES (1)", []) }"#,
        "or replace",
    ),
    // PS-423: bare tokens inside `stringify!` are a string at run time, in any
    // of the three bracket kinds, alone or as part of a joined statement.
    (
        "execute(stringify!(INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify![REPLACE INTO t VALUES (1)], [])",
        "replace into",
    ),
    (
        "execute(stringify! { UPDATE OR REPLACE t SET a = 1 }, [])",
        "or replace",
    ),
    (
        "execute(concat!(stringify!(INSERT OR), \" REPLACE INTO t\"), [])",
        "or replace",
    ),
    (
        "execute(concat!(stringify!(INSERT OR), stringify!(REPLACE INTO t)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(CREATE TABLE t (a BLOB PRIMARY KEY ON CONFLICT REPLACE)), [])",
        "on conflict replace",
    ),
    (
        "execute(std::stringify!(INSERT OR REPLACE INTO t), [])",
        "or replace",
    ),
    // PS-423 review: `stringify!` keeps the spacing of punctuation, so a minus
    // sign apart from the next one is no SQL comment, and neither is one with a
    // Rust comment between them.
    (
        "execute(stringify!(SELECT 1 - - 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(SELECT 1 -/**/- 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    (
        "execute(stringify!(SELECT 1 -\n- 1; INSERT OR REPLACE INTO t VALUES (1)), [])",
        "or replace",
    ),
    // PS-423: a `{` that never closes is one placeholder, it does not swallow
    // what follows.
    (r#"execute("{ INSERT OR REPLACE INTO t", [])"#, "or replace"),
];

/// Source text that holds no replacing statement.
const PLANTED_CLEAN: &[&str] = &[
    // A doc comment may name the statement.
    "/// never INSERT OR REPLACE here\nexecute(\"SELECT 1\")",
    // So may a nested block comment and a SQL `--` comment.
    "/* a /* b */ INSERT OR REPLACE INTO t */ execute(\"SELECT 1\")",
    r#"execute("SELECT 1 -- INSERT OR REPLACE INTO t", [])"#,
    r#"execute("SELECT 1 /* INSERT OR REPLACE INTO t */", [])"#,
    // Quoted data is not a statement.
    r#"execute("SELECT 'INSERT OR REPLACE INTO t'", [])"#,
    r#"execute("SELECT \"OR\" \"REPLACE\"", [])"#,
    r#"execute("SELECT [or replace] FROM t", [])"#,
    r#"execute("SELECT `or replace` FROM t", [])"#,
    r#"execute("INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2", [])"#,
    "execute(\"INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO \\\n                   UPDATE SET a = 2\", [])",
    // A continuation joins the words it separates: this is "orreplace".
    "execute(\"SELECT 'or\\\n                   replace'\", [])",
    // One word is not two.
    r#"execute("INSERT INTO or_replace VALUES (1)", [])"#,
    r#"execute("SELECT replacement FROM t WHERE a = 1 OR b = 2", [])"#,
    // Two statements are not one.
    r#"execute("SELECT a OR", []); execute("REPLACE", [])"#,
    // An escaped brace is not a placeholder.
    r#"execute("SELECT '{{' FROM t WHERE a = 1 OR {{b}} = 2", [])"#,
    r#"execute("INSERT INTO t VALUES (1)", [])"#,
    // PS-423: bare tokens that are not a statement, a quoted one, and a
    // `stringify!` that is not closed over the next statement.
    "execute(stringify!(INSERT INTO t VALUES (1)), [])",
    "execute(stringify!(SELECT OR), []); execute(stringify!(REPLACE), [])",
    "execute(stringify!(SELECT '\"OR REPLACE\"'), [])",
    "let name = stringify!(INSERT OR -- REPLACE INTO t\n);",
    // Joint minus signs are the SQL comment the macro prints them as.
    "execute(stringify!(SELECT 1 --1; INSERT OR REPLACE INTO t VALUES (1)), [])",
    "execute(stringify!(SELECT a--b; INSERT OR REPLACE INTO t VALUES (1)), [])",
    "INSERT OR REPLACE INTO t",
];

#[test]
fn the_scan_fires_on_every_planted_way_to_replace_a_row() {
    for &(planted, statement) in PLANTED_REPLACING {
        let found = replacing_statements(planted).unwrap();
        assert!(found.contains(&statement), "{planted}: found {found:?}");
    }
}

#[test]
fn the_scan_leaves_an_upsert_a_comment_and_quoted_data_alone() {
    for &clean in PLANTED_CLEAN {
        assert_eq!(replacing_statements(clean), Ok(Vec::new()), "{clean}");
    }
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
    assert!(replacing_statements("execute(\"INSERT OR REPLACE").is_err());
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
    // A path inside an inline module is read from another directory: refused
    // when the declaration is resolved.
    let inside = module_declarations("mod outer {\n    #[path = \"a.rs\"]\n    mod x;\n}").unwrap();
    assert_eq!(
        declared_files(Path::new("/c/src/m.rs"), &inside[0]),
        Err(ScanError::PathAttributeNotModelled("x".to_owned()))
    );
}

#[test]
fn a_declaration_means_the_file_rust_would_load() {
    let declaration = |source: &str| module_declarations(source).unwrap().remove(0);
    let files = |file: &str, source: &str| declared_files(Path::new(file), &declaration(source));
    let paths = |names: [&str; 2]| Ok(names.map(PathBuf::from).to_vec());
    assert_eq!(
        files("/c/src/m.rs", "mod x;"),
        paths(["/c/src/m/x.rs", "/c/src/m/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m/mod.rs", "mod x;"),
        paths(["/c/src/m/x.rs", "/c/src/m/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m.rs", "mod a { mod x; }"),
        paths(["/c/src/m/a/x.rs", "/c/src/m/a/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m.rs", "#[path = \"t/y.rs\"] mod x;"),
        Ok(vec![PathBuf::from("/c/src/t/y.rs")])
    );
}

/// A directory of this test under the system temp directory, empty and removed
/// when dropped. Not inside the repository: nothing is written there.
struct ScratchCrate {
    root: PathBuf,
}

impl ScratchCrate {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ps423-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        Self { root }
    }

    /// Writes `text` to `relative` under the crate and returns its path.
    fn write(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    fn scan(&self, relative: &str) -> Result<Vec<&'static str>, ScanError> {
        replacing_statements_of_file(&self.root.join(relative), &self.root)
    }
}

impl Drop for ScratchCrate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_module_declared_through_a_path_attribute_is_checked_where_it_really_is() {
    let scratch = ScratchCrate::new("path-remap");
    let lib = scratch.write(
        "src/mod.rs",
        "#[cfg(test)]\n#[path = \"helpers/x_tests.rs\"]\nmod remapped;\n\
         #[path = \"loose_tests.rs\"]\nmod loose;\n\
         #[cfg(test)]\nmod plain_tests;\n",
    );
    let remapped = scratch.write("src/helpers/x_tests.rs", "");
    let loose = scratch.write("src/loose_tests.rs", "");
    let plain = scratch.write("src/plain_tests.rs", "");
    let orphan = scratch.write("src/orphan_tests.rs", "");
    let files = [lib];
    let check = |target: &Path| declarations_of_file(&files, &fs::canonicalize(target).unwrap());
    // The module name `remapped` is not the file name `x_tests`.
    assert_eq!(check(&remapped), Ok(vec![true]));
    assert_eq!(check(&loose), Ok(vec![false]));
    assert_eq!(check(&plain), Ok(vec![true]));
    assert!(matches!(
        check(&orphan),
        Err(ScanError::ModuleNotDeclared(_))
    ));
}

#[test]
fn every_test_file_exempt_by_name_is_declared_under_cfg_test() {
    let exempt: Vec<PathBuf> = record_sources()
        .into_iter()
        .filter(|path| is_test_file(path))
        .collect();
    // The scan must have found the test files, or it passes on nothing.
    assert!(exempt.len() > 20, "{exempt:?}");
    let mut module_files = record_sources();
    module_files.push(records_root_file());
    for path in exempt {
        assert_eq!(
            declarations_of_file(&module_files, &fs::canonicalize(&path).unwrap()),
            Ok(vec![true]),
            "{}",
            path.display()
        );
    }
}

#[test]
fn no_record_store_replaces_a_row_by_deleting_it() {
    let sources: Vec<PathBuf> = record_sources()
        .into_iter()
        .filter(|path| !is_test_file(path))
        .collect();
    // The scan must have found the stores' own files, or it passes on nothing.
    assert!(
        sources
            .iter()
            .any(|path| path.ends_with("versioned.rs") || path.ends_with("identity_doc/sqlite.rs")),
        "{sources:?}"
    );
    for path in sources {
        assert_eq!(
            replacing_statements_of_file(&path, Path::new(env!("CARGO_MANIFEST_DIR"))),
            Ok(Vec::new()),
            "{}",
            path.display()
        );
    }
}

#[test]
fn stringify_makes_one_string_of_its_bare_tokens() {
    assert_eq!(
        lex("a stringify!(INSERT OR (x [y]) \"z\") b"),
        Ok(vec![
            Token::Word("a".to_owned()),
            Token::Text(" INSERT  OR (  x [  y ] )  \"z\" ".to_owned()),
            Token::Word("b".to_owned()),
        ])
    );
    // The semicolon and the braces inside it split no Rust statement.
    assert_eq!(
        literals_per_statement(&lex("f(stringify!{ a; b }, \"c\")").unwrap()).len(),
        1
    );
    assert_eq!(lex("stringify!(a (b)"), Err(ScanError::UnbalancedMacro));
    assert_eq!(lex("stringify![a"), Err(ScanError::UnbalancedMacro));
    // A name that is not followed by `!(` is no macro call.
    assert_eq!(
        lex("stringify = 1"),
        Ok(vec![
            Token::Word("stringify".to_owned()),
            Token::Punct('='),
            Token::Word("1".to_owned()),
        ])
    );
}

/// Source text the scan is known to miss: each needs a compiler to evaluate.
/// The test below fails when one is found, so a lifted limit is noticed and
/// the module docs are updated (PS-423).
const KNOWN_LIMITS: &[&str] = &[
    // Two `const` strings that a function joins: the statement is split over
    // two Rust statements and the join is a `format!` of two names.
    r#"const HEAD: &str = "UPDATE OR "; const TAIL: &str = "REPLACE t SET a = 1"; fn run() { execute(&format!("{HEAD}{TAIL}"), []) }"#,
    // The same with the pair joined by `concat()` over the two names.
    r#"const HEAD: &str = "UPDATE OR "; const TAIL: &str = "REPLACE t SET a = 1"; fn run() { execute(&[HEAD, TAIL].concat(), []) }"#,
    // A macro under another name: `inc!` is `include_str!`, and nothing here
    // evaluates a `use ... as`.
    r#"use std::include_str as inc; fn run() { batch(inc!("store.sql")); }"#,
    // Bare tokens that a macro of the crate turns into a string.
    r"execute(sql!(INSERT OR REPLACE INTO t VALUES (1)), [])",
];

#[test]
fn the_limits_of_the_scan_are_documented_by_a_fixture_each() {
    for &source in KNOWN_LIMITS {
        assert_eq!(
            replacing_statements(source),
            Ok(Vec::new()),
            "the scan now finds this: move it to PLANTED_REPLACING and update the docs: {source}"
        );
    }
}

/// `execute(concat!(...))` over `pieces`, each a string literal.
fn call_with_literals(pieces: &[&str]) -> String {
    let literals: Vec<String> = pieces.iter().map(|piece| format!("{piece:?}")).collect();
    format!("execute(concat!({}), [])", literals.join(", "))
}

/// The old scan: every run of adjacent literals of every statement, joined with
/// nothing and with a space. Cubic; kept here as the oracle for the linear one.
fn exhaustive_replacing_statements(source: &str) -> Result<Vec<&'static str>, ScanError> {
    let tokens = lex(source)?;
    let mut found = Vec::new();
    for literals in literals_per_statement(&tokens) {
        for start in 0..literals.len() {
            for end in start + 1..=literals.len() {
                for separator in ["", " "] {
                    add_statements(&literals[start..end].join(separator), true, &mut found);
                }
            }
        }
    }
    Ok(found)
}

fn sorted(found: Result<Vec<&'static str>, ScanError>) -> Result<Vec<&'static str>, ScanError> {
    found.map(|mut statements| {
        statements.sort_unstable();
        statements
    })
}

/// Pieces of a statement that the window is too short to see behind an opener:
/// `/*`, `INSERT O`, `gap` empty literals, `R REPLACE`, `*/`.
fn statement_behind_an_opener(gap: usize) -> String {
    let mut pieces = vec!["/*", "INSERT O"];
    pieces.extend(std::iter::repeat_n("", gap));
    pieces.extend(["R REPLACE", "*/"]);
    call_with_literals(&pieces)
}

#[test]
fn the_linear_scan_finds_what_the_exhaustive_scan_finds() {
    let long = call_with_literals(
        &["INSERT ", "O"]
            .into_iter()
            .chain(std::iter::repeat_n("", 2 * LITERAL_WINDOW))
            .chain(["R REPLACE INTO t"])
            .collect::<Vec<_>>(),
    );
    let corpus = PLANTED_REPLACING
        .iter()
        .map(|&(source, _)| source)
        .chain(PLANTED_CLEAN.iter().copied())
        .chain(KNOWN_LIMITS.iter().copied())
        .chain([long.as_str()]);
    for source in corpus {
        assert_eq!(
            sorted(replacing_statements(source)),
            sorted(exhaustive_replacing_statements(source)),
            "{source}"
        );
    }
}

#[test]
fn a_statement_of_more_literals_than_the_window_is_read_joined_whole() {
    let pieces: Vec<&str> = ["INSERT ", "O"]
        .into_iter()
        .chain(std::iter::repeat_n("", 2 * LITERAL_WINDOW))
        .chain(["R REPLACE INTO t"])
        .collect();
    assert_eq!(
        sorted(replacing_statements(&call_with_literals(&pieces))),
        Ok(vec!["or replace", "replace into"])
    );
}

#[test]
fn a_statement_behind_an_opener_is_seen_within_the_window_and_missed_beyond_it() {
    // The cost of the cap, stated at its exact edge: the run that starts at
    // `INSERT O` ends with `R REPLACE` or one literal short of it. The
    // exhaustive scan sees both.
    let within = statement_behind_an_opener(LITERAL_WINDOW - 2);
    let beyond = statement_behind_an_opener(LITERAL_WINDOW - 1);
    assert_eq!(replacing_statements(&within), Ok(vec!["or replace"]));
    assert_eq!(replacing_statements(&beyond), Ok(Vec::new()));
    assert_eq!(
        exhaustive_replacing_statements(&beyond),
        Ok(vec!["or replace"])
    );
}

/// How long the scan of `source` takes.
fn time_of(source: &str) -> (Result<Vec<&'static str>, ScanError>, std::time::Duration) {
    let started = std::time::Instant::now();
    let found = replacing_statements(source);
    (found, started.elapsed())
}

#[test]
fn a_statement_of_600_literals_is_scanned_in_under_a_second() {
    // The old scan took 134 s on 600 literals (PS-398 review).
    let limit = std::time::Duration::from_secs(1);
    let plain: Vec<&str> = std::iter::repeat_n("SELECT 1 ", 598)
        .chain(["INSERT OR", "REPLACE INTO t"])
        .collect();
    let hiding: Vec<&str> = std::iter::repeat_n("/* ' [ -- ", 600).collect();
    let words: Vec<&str> = std::iter::repeat_n("OR ", 600).collect();
    for (name, pieces, expected) in [
        ("plain", plain, vec!["or replace", "replace into"]),
        ("openers", hiding, Vec::new()),
        ("words", words, Vec::new()),
    ] {
        let (found, elapsed) = time_of(&call_with_literals(&pieces));
        assert_eq!(sorted(found), Ok(expected), "{name}");
        assert!(elapsed < limit, "{name}: {elapsed:?}");
    }
}

#[test]
fn the_time_of_the_scan_grows_with_the_literals_and_not_with_their_square() {
    // 1200 literals is twice 600: a linear scan takes about twice as long, a
    // quadratic one four times, a cubic one eight. The loose factor of 6 keeps
    // the test steady on a busy machine.
    let pieces = |count: usize| call_with_literals(&vec!["SELECT 1 "; count]);
    let (small, large) = (pieces(600), pieces(2400));
    let best_of = |source: &str| (0..3).map(|_| time_of(source).1).min().unwrap();
    let (small_time, large_time) = (best_of(&small), best_of(&large));
    assert!(
        large_time < small_time * 24,
        "600 literals: {small_time:?}, 2400: {large_time:?}"
    );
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
