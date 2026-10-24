// SPDX-License-Identifier: AGPL-3.0-only
//! The scanner behind `tests/source_rules.rs`: it reads product source as text
//! with comments and literals blanked, so a rule cannot be hidden in a comment
//! or a string and cannot be fooled by one.
//!
//! The rules (ADR 0001 section 2.7 rule 5 and spike S1):
//!
//! - every call of a libsignal `message_decrypt*` function (`message_decrypt`,
//!   `message_decrypt_prekey`, `message_decrypt_signal`, anything with that
//!   prefix) is wrapped in `Zeroizing::new(` on the same line, because those
//!   functions return the plaintext in a plain `Vec<u8>`;
//! - such a function is never renamed with `use ... as ...` and never used as a
//!   value (`let open = message_decrypt;`), because both would hide a call from
//!   the first rule;
//! - the system clock and `KyberPreKeyRecord::generate` are never named;
//! - `Seed::generate` is named only inside `creation::begin` ([`seed_generate`]);
//! - public key bytes are parsed only in `curve_key` and `bundle_wire`, a key pair
//!   is assembled from bytes only in `prekeys/secrets.rs`, and libsignal's
//!   `IdentityKey::decode` is named nowhere ([`key_parse`]).
//!
//! Every way past a rule that a reviewer or this file found is a permanent
//! fixture under `tests/fixtures/source_rules/` (handbook: guards need
//! adversarial fixtures).

pub mod key_parse;
pub mod seed_generate;

/// Name prefix of libsignal's plaintext-returning decrypt functions.
const DECRYPT_PREFIX: &str = "message_decrypt";

/// The wrapper that must surround every decrypt call.
const WIPING_WRAPPER: &str = "Zeroizing::new(";

/// What a scan of one source text found.
pub struct Scan {
    /// Number of calls of a `message_decrypt*` function.
    pub calls: usize,
    /// One message per rule violation, with its line number.
    pub violations: Vec<String>,
}

/// Replaces comments with spaces and the content of string and char literals
/// with spaces, keeping every newline and every code character in place.
pub fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    while at < chars.len() {
        let next = chars.get(at + 1).copied();
        at = match (chars[at], next) {
            ('/', Some('/')) => blank_line_comment(&chars, at, &mut out),
            ('/', Some('*')) => blank_block_comment(&chars, at, &mut out),
            ('"', _) => blank_string(&chars, at, &mut out),
            ('r', _) if starts_raw_string(&chars, at) => blank_raw_string(&chars, at, &mut out),
            ('\'', _) => blank_char_literal(&chars, at, &mut out),
            (other, _) => {
                out.push(other);
                at + 1
            }
        };
    }
    out
}

/// Pushes a space, or the newline itself so that line numbers survive.
fn push_blank(character: char, out: &mut String) {
    out.push(if character == '\n' { '\n' } else { ' ' });
}

fn blank_line_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut at = start;
    while at < chars.len() && chars[at] != '\n' {
        out.push(' ');
        at += 1;
    }
    at
}

/// Block comments nest in Rust.
fn blank_block_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut depth = 0_usize;
    let mut at = start;
    while at < chars.len() {
        let pair = (chars[at], chars.get(at + 1).copied());
        if pair == ('/', Some('*')) {
            depth += 1;
            out.push_str("  ");
            at += 2;
        } else if pair == ('*', Some('/')) {
            depth -= 1;
            out.push_str("  ");
            at += 2;
            if depth == 0 {
                break;
            }
        } else {
            push_blank(chars[at], out);
            at += 1;
        }
    }
    at
}

/// A normal string literal, honouring backslash escapes.
fn blank_string(chars: &[char], start: usize, out: &mut String) -> usize {
    out.push('"');
    let mut at = start + 1;
    while at < chars.len() && chars[at] != '"' {
        let width = if chars[at] == '\\' { 2 } else { 1 };
        for character in chars.iter().skip(at).take(width) {
            push_blank(*character, out);
        }
        at += width;
    }
    if at < chars.len() {
        out.push('"');
        at += 1;
    }
    at
}

/// Number of `#` after an `r` that starts a raw string, if it is one.
fn raw_string_hashes(chars: &[char], start: usize) -> Option<usize> {
    let hashes = chars[start + 1..]
        .iter()
        .take_while(|character| **character == '#')
        .count();
    (chars.get(start + 1 + hashes) == Some(&'"')).then_some(hashes)
}

/// Whether the `r` at `start` opens a raw string: `r"…"`, `r#"…"#`, and the
/// byte and C forms `br"…"`, `br#"…"#`, `cr"…"`, `cr#"…"#`. An `r` that ends an
/// identifier (`bar"`) is not one.
fn starts_raw_string(chars: &[char], start: usize) -> bool {
    if raw_string_hashes(chars, start).is_none() {
        return false;
    }
    let has_prefix = start > 0 && matches!(chars[start - 1], 'b' | 'c');
    let before_literal = start.checked_sub(1 + usize::from(has_prefix));
    before_literal.is_none_or(|at| !is_identifier_char(chars[at]))
}

fn blank_raw_string(chars: &[char], start: usize, out: &mut String) -> usize {
    let hashes = raw_string_hashes(chars, start).unwrap_or(0);
    let closing: Vec<char> = std::iter::once('"')
        .chain(std::iter::repeat_n('#', hashes))
        .collect();
    let body_start = start + 2 + hashes;
    out.push('r');
    out.extend(std::iter::repeat_n('#', hashes));
    out.push('"');
    let mut at = body_start;
    while at < chars.len() && !chars[at..].starts_with(&closing) {
        push_blank(chars[at], out);
        at += 1;
    }
    for character in chars.iter().skip(at).take(closing.len()) {
        out.push(*character);
    }
    (at + closing.len()).min(chars.len())
}

/// A char literal (`'x'`, `'\n'`, `'"'`) is blanked; a lifetime (`'a`) is not.
fn blank_char_literal(chars: &[char], start: usize, out: &mut String) -> usize {
    let closing = if chars.get(start + 1) == Some(&'\\') {
        // The escaped character itself may be a quote (`'\''`): look after it.
        chars
            .iter()
            .skip(start + 3)
            .position(|character| *character == '\'')
            .map(|offset| start + 3 + offset)
    } else {
        (chars.get(start + 2) == Some(&'\'')).then_some(start + 2)
    };
    let Some(closing) = closing else {
        out.push('\'');
        return start + 1;
    };
    out.push('\'');
    out.extend(std::iter::repeat_n(' ', closing - start - 1));
    out.push('\'');
    closing + 1
}

fn is_identifier_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

fn is_identifier_byte(byte: u8) -> bool {
    is_identifier_char(char::from(byte))
}

/// Whether `text` contains `word` with no identifier character on either side.
fn contains_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(index, _)| {
        let before = index == 0 || !is_identifier_byte(text.as_bytes()[index - 1]);
        let after = text
            .as_bytes()
            .get(index + word.len())
            .is_none_or(|byte| !is_identifier_byte(*byte));
        before && after
    })
}

/// Whether `text`, ignoring trailing whitespace, ends with `word` as a whole word.
fn ends_with_word(text: &str, word: &str) -> bool {
    let trimmed = text.trim_end();
    trimmed.strip_suffix(word).is_some_and(|before| {
        before
            .as_bytes()
            .last()
            .is_none_or(|byte| !is_identifier_byte(*byte))
    })
}

/// Whether the text at `index` sits inside a `use` declaration: the statement
/// that ends at the next `;` has the keyword `use` at its start.
fn inside_use_statement(code: &str, index: usize) -> bool {
    let head = &code[..index];
    let statement = head.rfind(';').map_or(head, |end| &head[end + 1..]);
    statement
        .match_indices("use")
        .any(|(at, _)| is_use_declaration_keyword(statement, at))
}

/// Whether the `use` at `at` is the keyword that starts a declaration, and not
/// a precise-capturing bound (`impl Sized + use<'a>`), a raw identifier
/// (`r#use`) or a longer word.
///
/// A declaration starts the statement, or follows what ends the item before it
/// (`{`, `}`), an attribute (`]`) or a visibility (`pub`, `pub(crate)`).
fn is_use_declaration_keyword(statement: &str, at: usize) -> bool {
    let bytes = statement.as_bytes();
    let whole_word = (at == 0 || !is_identifier_byte(bytes[at - 1]))
        && bytes
            .get(at + "use".len())
            .is_none_or(|byte| !is_identifier_byte(*byte));
    let before = statement[..at].trim_end();
    let starts_declaration = before.is_empty()
        || before.ends_with(['{', '}', ']', ')'])
        || ends_with_word(before, "pub");
    let is_bound = statement[at + "use".len()..].trim_start().starts_with('<');
    whole_word && starts_declaration && !is_bound
}

/// The text of the line before `index`, without any `path::` qualifier that
/// ends it (`libsignal_protocol::message_decrypt(` is the same call).
fn line_prefix_without_path(code: &str, index: usize) -> &str {
    let mut prefix = code[..index].rsplit('\n').next().unwrap_or_default();
    while let Some(without_separator) = prefix.trim_end().strip_suffix("::") {
        prefix =
            without_separator.trim_end_matches(|character: char| is_identifier_char(character));
    }
    prefix
}

fn line_number(code: &str, index: usize) -> usize {
    code[..index].matches('\n').count() + 1
}

/// Checks the decrypt rules on one source text.
pub fn scan_decrypt_rule(source: &str) -> Scan {
    let code = code_only(source);
    let mut scan = Scan {
        calls: 0,
        violations: Vec::new(),
    };
    for (index, _) in code.match_indices(DECRYPT_PREFIX) {
        let starts_name = index == 0 || !is_identifier_byte(code.as_bytes()[index - 1]);
        if !starts_name {
            continue;
        }
        let name_end = index
            + code[index..]
                .bytes()
                .take_while(|byte| is_identifier_byte(*byte))
                .count();
        let name = &code[index..name_end];
        let after = code[name_end..].trim_start();
        let line = line_number(&code, index);

        // A call first: a use path never contains `(`, so `name(` is a call even
        // when a `use` word (a bound, a parameter named `r#use`) came before it.
        if after.starts_with('(') {
            scan.calls += 1;
            let prefix = line_prefix_without_path(&code, index);
            if ends_with_word(prefix, "fn") {
                scan.violations
                    .push(format!("line {line}: a function is named `{name}`"));
            } else if !prefix.trim_end().ends_with(WIPING_WRAPPER) {
                scan.violations.push(format!(
                    "line {line}: `{name}(` is not wrapped in `{WIPING_WRAPPER}` on the same line"
                ));
            }
        } else if inside_use_statement(&code, index) {
            if contains_word(
                after.split([',', ';', '}']).next().unwrap_or_default(),
                "as",
            ) {
                scan.violations
                    .push(format!("line {line}: `{name}` is renamed with `as`"));
            }
        } else {
            scan.violations.push(format!(
                "line {line}: `{name}` is used other than as a call"
            ));
        }
    }
    scan
}

/// Lines (1-based) of `source` that name something the clock rule forbids.
pub fn forbidden_clock_lines(source: &str) -> Vec<usize> {
    let code = code_only(source);
    code.lines()
        .enumerate()
        .filter(|(_, line)| {
            line.contains("SystemTime::now") || line.contains("KyberPreKeyRecord::generate")
        })
        .map(|(number, _)| number + 1)
        .collect()
}
