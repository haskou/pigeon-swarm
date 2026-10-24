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
//!    a `/*` or `//` inside a string opens no comment.
//! 2. [`sql_tokens`] reads SQL text the way SQLite does: `--` runs to the end
//!    of the line, `/* ... */` is a space, `'...'`, `"..."` and `` `...` `` are
//!    one quoted token, and so is `[...]`. The literals of one Rust statement (the tokens between
//!    two of `;`, `{` and `}`) are tried alone and as every run of adjacent
//!    ones, joined with nothing and with a space, so `concat!`, `format!`,
//!    `.join(...)` and a plain split over several literals all end up as one
//!    SQL text. A `{...}` format placeholder stands for any word.
//!
//! What it does not do (it needs a compiler to evaluate it): a statement split
//! over two Rust statements, such as two `const` strings that a function joins.
//! The unit-of-work rule in the module docs of `versioned` keeps every write
//! behind one helper; this scan is the net under it.
//!
//! The files exempt by name (`*_tests.rs`, `fixtures.rs`, `test_support.rs`) are
//! each checked to be declared under `#[cfg(test)]` in their parent module.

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
    ModuleNotDeclared(String),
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

/// Reads Rust `source` into tokens: comments are dropped and string literals
/// are decoded. Anything unterminated is an error.
fn lex(source: &str) -> Result<Vec<Token>, ScanError> {
    let mut lexer = Lexer {
        characters: source.chars().collect(),
        at: 0,
    };
    let mut tokens = Vec::new();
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
            tokens.push(Token::Punct(character));
            lexer.at += 1;
        }
    }
    Ok(tokens)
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
/// or `'`, and the wrong reading only costs a false alarm.
fn sql_tokens(text: &str) -> Vec<SqlToken> {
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
            ('{', Some('{')) => {
                tokens.push(SqlToken::Other);
                at += 2;
            }
            ('{', _) => {
                tokens.push(SqlToken::Placeholder);
                at = characters[at..]
                    .iter()
                    .position(|c| *c == '}')
                    .map_or(characters.len(), |close| at + close + 1);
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

/// The replacing statements that Rust `source` contains. Every run of adjacent
/// literals of a statement is read as one SQL text, joined with nothing (a
/// word split over two literals) and with a space (two words in two literals),
/// and the run of one literal is read alone, so an earlier literal that opens a
/// comment, a quote or a `--` cannot hide a later one.
fn replacing_statements(source: &str) -> Result<Vec<&'static str>, ScanError> {
    let tokens = lex(source)?;
    let mut found = Vec::new();
    for literals in literals_per_statement(&tokens) {
        for start in 0..literals.len() {
            for end in start + 1..=literals.len() {
                for separator in ["", " "] {
                    let sql = sql_tokens(&literals[start..end].join(separator));
                    for statement in REPLACING_STATEMENTS {
                        if !found.contains(&statement) && contains_statement(&sql, statement) {
                            found.push(statement);
                        }
                    }
                }
            }
        }
    }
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

/// For each `mod <module>;` declaration of the Rust `parent` source, whether
/// its attributes include exactly `#[cfg(test)]`. `all(test, ..)`, `any(test, ..)`
/// and `not(test)` do not count: only a bare `cfg(test)` keeps the module out
/// of every non-test build. An inline `mod <module> { }` is no declaration of
/// the file, and none at all is an error.
fn module_declarations_under_cfg_test(parent: &str, module: &str) -> Result<Vec<bool>, ScanError> {
    let tokens = lex(parent)?;
    let mut declarations = Vec::new();
    for at in 0..tokens.len() {
        let declares = matches!(
            &tokens[at..],
            [Token::Word(keyword), Token::Word(name), Token::Punct(';'), ..]
                if keyword == "mod" && name == module
        );
        if declares {
            declarations.push(has_cfg_test_attribute(&tokens[..at]));
        }
    }
    if declarations.is_empty() {
        return Err(ScanError::ModuleNotDeclared(module.to_owned()));
    }
    Ok(declarations)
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

/// Whether the attributes right before an item (the tokens `before` it, ending
/// with its visibility) include `#[cfg(test)]`.
fn has_cfg_test_attribute(before: &[Token]) -> bool {
    let mut end = before.len();
    if end > 0 && before[end - 1] == Token::Punct(')') {
        // `pub(crate)`, `pub(in crate::records)`.
        end = matching_opener(before, end - 1).unwrap_or(0);
    }
    if end > 0 && before[end - 1] == Token::Word("pub".to_owned()) {
        end -= 1;
    }
    let cfg_test = [
        Token::Word("cfg".to_owned()),
        Token::Punct('('),
        Token::Word("test".to_owned()),
        Token::Punct(')'),
    ];
    while end > 0 && before[end - 1] == Token::Punct(']') {
        let Some(open) = matching_opener(before, end - 1) else {
            return false;
        };
        if open == 0 || before[open - 1] != Token::Punct('#') {
            return false;
        }
        if before[open + 1..end - 1] == cfg_test {
            return true;
        }
        end = open - 1;
    }
    false
}

/// The module file that declares `file` (`dir/x.rs` is declared in `dir.rs` or
/// `dir/mod.rs`).
fn parent_module_file(file: &Path) -> PathBuf {
    let directory = file.parent().unwrap();
    let name = directory.file_name().unwrap().to_str().unwrap();
    let sibling = directory.with_file_name(format!("{name}.rs"));
    if sibling.exists() {
        sibling
    } else {
        directory.join("mod.rs")
    }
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
        sql_tokens(text)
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
fn a_module_is_under_cfg_test_only_with_a_bare_cfg_test_attribute() {
    for (parent, expected) in [
        ("#[cfg(test)]\nmod x;", vec![true]),
        ("#[cfg(test)]\npub mod x;", vec![true]),
        ("#[cfg(test)]\npub(crate) mod x;", vec![true]),
        ("#[cfg(test)]\npub(in crate::records) mod x;", vec![true]),
        ("#[cfg(test)]\n#[allow(dead_code)]\nmod x;", vec![true]),
        ("#[allow(dead_code)]\n#[cfg(test)]\nmod x;", vec![true]),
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
    ] {
        assert_eq!(
            module_declarations_under_cfg_test(parent, "x"),
            Ok(expected),
            "{parent}"
        );
    }
}

#[test]
fn a_module_that_is_not_declared_as_a_file_is_an_error() {
    for parent in ["", "mod y;", "#[cfg(test)]\nmod x {}", "use x;"] {
        assert_eq!(
            module_declarations_under_cfg_test(parent, "x"),
            Err(ScanError::ModuleNotDeclared("x".to_owned())),
            "{parent}"
        );
    }
}

#[test]
fn every_test_file_exempt_by_name_is_declared_under_cfg_test() {
    let exempt: Vec<PathBuf> = record_sources()
        .into_iter()
        .filter(|path| is_test_file(path))
        .collect();
    // The scan must have found the test files, or it passes on nothing.
    assert!(exempt.len() > 20, "{exempt:?}");
    for path in exempt {
        let parent = parent_module_file(&path);
        let module = path.file_stem().unwrap().to_str().unwrap();
        let parent_source = fs::read_to_string(&parent).unwrap();
        assert_eq!(
            module_declarations_under_cfg_test(&parent_source, module),
            Ok(vec![true]),
            "{} in {}",
            path.display(),
            parent.display()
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
        let source = fs::read_to_string(&path).unwrap();
        assert_eq!(
            replacing_statements(&source),
            Ok(Vec::new()),
            "{}",
            path.display()
        );
    }
}
