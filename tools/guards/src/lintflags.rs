// SPDX-License-Identifier: AGPL-3.0-only
//! Finds compiler flags that lower a guarded lint in build files (PS-098,
//! ADR 0002 section 5, follow-up 1): the `justfile`, cargo config files, the
//! `./dev` script, every `Dockerfile` the gate builds (the root one and those of
//! the dev, wasm, key-type lint, refactor and CLI end-to-end images) and the shell
//! scripts under `tools/dev`, `tools/dev/wasm` and `tools/guards/keylint` (the
//! list is in [`crate::lintcheck`]).
//!
//! The text is decoded first: every numeric escape is resolved before the
//! split, in either hex case (`\x1F`, `\037` and `\0037`, `\u001F`,
//! `\U0000001f` and `\u{1f}` all stand for the character of their value, so the
//! unit separator `0x1f` of `CARGO_ENCODED_RUSTFLAGS` is read however it is
//! spelled), and the `$` of a `$'…'` string is dropped. That is text A. The shell
//! does not pass a redirection (`<`, `>`, `>>`, `<<`, `<<<`, `&>`, `>&`, with its
//! file descriptor digits and its target, unless the sign is escaped by a
//! backslash) as an argument, so text B is A without its redirections: `-A 2>&1
//! <lint>` is `-A <lint>` there. A is read too, because a `>` inside a string
//! (`RUSTFLAGS="-Cmetadata=a> --cap-lints allow"`) would make B eat the flag behind
//! it. Each text is split into words, so a
//! flag and its lint name may sit on different lines (a multi-line
//! `rustflags = [ … ]` array, a `\` continuation in a recipe). The words are
//! separated by blanks, quotes, `=`, `,`, brackets, backslashes, the shell
//! metacharacters `;`, `|`, `&`, `(`, `)`, `<`, `>` and a backtick, and the
//! unit separator `0x1f`, so `RUSTFLAGS="-A clippy::all"`,
//! `rustflags = ["-A", "clippy::all"]`, `--allow=clippy::all` and
//! `(cargo clippy -- -A clippy::all)` read alike. Text C is A with quotes and
//! backslashes deleted and a backslash before a line break deleted with the break
//! and the indent after it, keeping the original line numbers, and text D is C
//! without its redirections. The whole flag check, and the mention of the
//! negative-control feature, run on all four texts, and a `(line, kind)` is
//! reported once. So a constant spelling that a shell lexer or `just` joins
//! (`"--cap-""lints"`, `--cap-'lints'`, `--ca\p-lints`, `-'A'`,
//! `lint-neg''ative-controls`, `--cap-` before a line break and `lints` after it
//! and its indent) is read too. A redirect target that spells a lint
//! (`-A >warnings`) is a finding of A, a false positive that is cheaper than a
//! hole. Lint names
//! are read like rustc reads them: `-` is `_` (`-A clippy::disallowed-types`
//! works), and the old names ([`crate::rules::RENAMED_GUARDED_LINTS`]) stand
//! for the current lint.
//!
//! The cap is a positive rule (PS-918, guide `guards-and-source-rules.md`): every
//! word that contains `cap-lints` is a finding unless the next word is exactly
//! `forbid`. `forbid` is the only harmless cap level; `deny` is a finding too,
//! because under the manifest `forbid(unsafe_code)` it removes the E0453
//! refusal of a source `allow(unsafe_code)`, so that source's `unsafe` block
//! compiles; a bare block stays refused under `deny` alone (`allow` and `warn`
//! compile it too). So `--cap-lints $LEVEL`, `--cap-lints=${LEVEL}` and the
//! `CARGO_ENCODED_RUSTFLAGS` form joined by `0x1f` (the character itself or a
//! text form) are findings: constant text in a read file is a spelling and a
//! finding; a variable or command substitution is row 6.
//!
//! # Stop line
//!
//! This is a text scan, and it reads what a text can say: quotes, numeric
//! escapes, line continuations and redirections. Any shell expansion (a
//! variable, a command substitution, a brace expansion, a glob, `eval`) builds
//! the flag at run time and is row 6 of ADR 0004 section 10, held by that row's
//! review pin and, for the cap, by the compiler oracle of
//! `tools/dev/clippy-conf-dir-selftest.sh`. A redirection target that is quoted
//! and holds a blank (`-A >'a b' <lint>`) is not read as one target and is row 6
//! too. No further lexing is added to this scan.
//!
//! # Known limitations
//!
//! Only the files the caller passes in are read; a flag assembled at run
//! time (`$FLAG allow`, `--cap-{{ "lints" }}` in a justfile) is row 6 of ADR
//! 0004 section 10, and a flag in an environment variable set outside the
//! repository is row 7. A flag name in a comment is reported too (a false
//! positive is cheaper than a hole).

use crate::lintconfig::ConfigHit;
use crate::rules::{NEGATIVE_CONTROL_FEATURE, WARNINGS_GROUP, guarded_lint, is_guarded_group};
use std::collections::BTreeMap;

/// Characters that end a word besides white space: quotes, `=`, `,`, brackets,
/// the backslash of a continuation, the shell metacharacters that can glue a
/// lint name to the next token, and the unit separator `0x1f` that joins the
/// flags in `CARGO_ENCODED_RUSTFLAGS` (cargo documentation, "Environment
/// variables").
const WORD_SEPARATORS: &str = "\"'=,[]\\\u{1f};|&()<>`";

/// The text of the cap flag; any word that contains it is read by [`cap_finding`].
const CAP_LINTS_FLAG: &str = "cap-lints";

/// The only word that may follow `cap-lints` (holder accepted by SL-PS918):
/// every other level, a variable, or nothing at all can lower the guarded
/// lints. `deny` is not harmless: it removes the E0453 refusal of a source
/// `allow(unsafe_code)` under the manifest `forbid`.
const HARMLESS_CAP_LEVELS: [&str; 1] = ["forbid"];

/// `text` with every numeric escape decoded to the character it names and the
/// `$` of a `$'…'` or `$"…"` string dropped, and the original 1-based line of each
/// character kept.
fn decode_numeric_escapes(text: &str) -> (String, Vec<usize>) {
    let characters: Vec<char> = text.chars().collect();
    let mut decoded = String::new();
    let mut lines = Vec::new();
    let mut line = 1;
    let mut at = 0;
    while at < characters.len() {
        let start_line = line;
        // The `$` of an ANSI-C string (`$'…'`) or a translated string (`$"…"`) belongs to the quote.
        if characters[at] == '$' && matches!(characters.get(at + 1), Some('\'' | '"')) {
            at += 1;
            continue;
        }
        let (character, end) = match numeric_escape(&characters, at) {
            Some((character, end)) => (character, end),
            None => (characters[at], at + 1),
        };
        decoded.push(character);
        lines.push(start_line);
        for character in &characters[at..end] {
            if *character == '\n' {
                line += 1;
            }
        }
        at = end;
    }
    (decoded, lines)
}

/// The character a numeric escape at `at` names and the index after it: `\x`
/// with one or two hex digits, an octal escape with an optional leading `0` and
/// one to three octal digits, `\u` with one to four hex digits, `\U` with one
/// to eight, or `\u{…}` with one or more. Hex digits may be either case.
fn numeric_escape(characters: &[char], at: usize) -> Option<(char, usize)> {
    if characters.get(at) != Some(&'\\') {
        return None;
    }
    let next = *characters.get(at + 1)?;
    let (digits_start, digits_end, radix) = match next {
        'x' => {
            let start = at + 2;
            (start, take_digits(characters, start, 16, 2), 16)
        }
        'u' if characters.get(at + 2) == Some(&'{') => {
            let start = at + 3;
            let end = take_digits(characters, start, 16, usize::MAX);
            if characters.get(end) != Some(&'}') {
                return None;
            }
            (start, end, 16)
        }
        'u' => {
            let start = at + 2;
            (start, take_digits(characters, start, 16, 4), 16)
        }
        'U' => {
            let start = at + 2;
            (start, take_digits(characters, start, 16, 8), 16)
        }
        '0'..='7' => {
            let mut start = at + 1;
            if characters.get(start) == Some(&'0') {
                start += 1;
            }
            (start, take_digits(characters, start, 8, 3), 8)
        }
        _ => return None,
    };
    if digits_end == digits_start {
        return None;
    }
    let digits: String = characters[digits_start..digits_end].iter().collect();
    let value = u32::from_str_radix(&digits, radix).ok()?;
    let character = char::from_u32(value)?;
    let end = if next == 'u' && characters.get(at + 2) == Some(&'{') {
        digits_end + 1
    } else {
        digits_end
    };
    Some((character, end))
}

/// The end of the run of at most `max` digits of `radix` that starts at `start`.
fn take_digits(characters: &[char], start: usize, radix: u32, max: usize) -> usize {
    let mut end = start;
    while end < characters.len() && end - start < max && characters[end].is_digit(radix) {
        end += 1;
    }
    end
}

/// Words of `text` with the 1-based line each starts on; `lines` holds the
/// original line of every character of `text`.
fn words(text: &str, lines: &[usize]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line = 1;
    for (position, character) in text.chars().enumerate() {
        let separator = character.is_whitespace() || WORD_SEPARATORS.contains(character);
        if separator {
            if !current.is_empty() {
                out.push((start_line, std::mem::take(&mut current)));
            }
        } else {
            if current.is_empty() {
                start_line = lines.get(position).copied().unwrap_or(1);
            }
            current.push(character);
        }
    }
    if !current.is_empty() {
        out.push((start_line, current));
    }
    out
}

/// `text` without its redirections, each character keeping its original line:
/// `<`, `>`, `>>`, `<<`, `<<<`, `&>`, `>&` and `>|` with the file descriptor digits
/// in front (`2>`) and the target behind (`>log`, `>&1`). The shell does not pass
/// them as arguments, so `-A 2>&1 <lint>` and `--cap-lints >forbid allow` are the
/// flags `-A <lint>` and `--cap-lints allow`.
fn without_redirections(text: &str, lines: &[usize]) -> (String, Vec<usize>) {
    let characters: Vec<char> = text.chars().collect();
    let mut kept = String::new();
    let mut kept_lines = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        let character = characters[at];
        let escaped = at > 0 && characters[at - 1] == '\\';
        let starts_redirection = !escaped
            && (matches!(character, '<' | '>')
                || (character == '&' && characters.get(at + 1) == Some(&'>')));
        if !starts_redirection {
            kept.push(character);
            kept_lines.push(lines.get(at).copied().unwrap_or(1));
            at += 1;
            continue;
        }
        drop_file_descriptor_digits(&mut kept, &mut kept_lines);
        at = end_of_redirection(&characters, at);
    }
    (kept, kept_lines)
}

/// Removes the digits at the end of `kept` when they form a word of their own
/// (`2` in `-A 2>log`), the file descriptor of the redirection that follows.
fn drop_file_descriptor_digits(kept: &mut String, kept_lines: &mut Vec<usize>) {
    let digits = kept.chars().rev().take_while(char::is_ascii_digit).count();
    let before = kept.chars().rev().nth(digits);
    let word_start = before.is_none_or(|c| c.is_whitespace() || WORD_SEPARATORS.contains(c));
    if digits > 0 && word_start {
        for _ in 0..digits {
            kept.pop();
            kept_lines.pop();
        }
    }
}

/// The index after the redirection that starts at `at`: the operator, the blanks
/// behind it and the target word up to white space or a shell metacharacter.
fn end_of_redirection(characters: &[char], at: usize) -> usize {
    let mut end = at;
    while matches!(characters.get(end), Some('<' | '>' | '&')) {
        end += 1;
    }
    if characters.get(end - 1) == Some(&'>') && characters.get(end) == Some(&'|') {
        end += 1;
    }
    while matches!(characters.get(end), Some(' ' | '\t')) {
        end += 1;
    }
    while characters
        .get(end)
        .is_some_and(|c| !c.is_whitespace() && !";|&()<>".contains(*c))
    {
        end += 1;
    }
    end
}

/// `text` with quotes and backslashes deleted and a backslash before a line
/// break deleted with the break and the indent after it, each character keeping
/// its original line.
fn without_shell_quoting(text: &str, lines: &[usize]) -> (String, Vec<usize>) {
    let characters: Vec<char> = text.chars().collect();
    let mut joined = String::new();
    let mut joined_lines = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        let character = characters[at];
        let line = lines.get(at).copied().unwrap_or(1);
        if character == '\\' && characters.get(at + 1) == Some(&'\n') {
            // `just` and the shell join the two lines; the indent of the next line is not part of the word.
            at += 2;
            while matches!(characters.get(at), Some(' ' | '\t')) {
                at += 1;
            }
            continue;
        }
        if matches!(character, '"' | '\'' | '\\') {
            at += 1;
            continue;
        }
        joined.push(character);
        joined_lines.push(line);
        at += 1;
    }
    (joined, joined_lines)
}

/// Findings in `text` (a `justfile`, a shell script, a cargo config file, a
/// `Dockerfile`): `-A <lint>`, `-A<lint>`, `--allow <lint>`, `--allow=<lint>`,
/// the same with `-W` / `--warn` / `--force-warn`, every `cap-lints` word not
/// followed by `forbid` (`--cap-lints allow`, `--cap-lints=$LEVEL`,
/// `--cap-lints deny`), and any mention of the negative-control feature of
/// `pigeon-crypto`.
///
/// Four texts are read and a `(line, kind)` is reported once: A, the text with
/// its numeric escapes decoded; B, A without its redirections; C, A with quotes,
/// backslashes and continuations joined; D, C without its redirections. A and C
/// trust nothing about `>` and `<`, so a sign inside a string cannot eat the flag
/// behind it; B and D read a flag that a redirection separates from its value.
/// Text A stays because C can glue what A keeps apart: quotes join a variable and
/// the flag behind it (`$BASE""-A warnings` is one word `$BASE-A` in C), so only A
/// sees the flag `-A warnings`.
#[must_use]
pub fn flag_suppressions(text: &str) -> Vec<ConfigHit> {
    let (decoded, decoded_lines) = decode_numeric_escapes(text);
    let (unredirected, unredirected_lines) = without_redirections(&decoded, &decoded_lines);
    let (joined, joined_lines) = without_shell_quoting(&decoded, &decoded_lines);
    let (joined_unredirected, joined_unredirected_lines) =
        without_redirections(&joined, &joined_lines);
    let mut found: BTreeMap<(usize, String), String> = BTreeMap::new();
    for (read, lines) in [
        (&decoded, &decoded_lines),
        (&unredirected, &unredirected_lines),
        (&joined, &joined_lines),
        (&joined_unredirected, &joined_unredirected_lines),
    ] {
        let read_words = words(read, lines);
        for (position, (line, word)) in read_words.iter().enumerate() {
            let next = read_words.get(position + 1).map(|(_, next)| next.as_str());
            for finding in findings(word, next) {
                found.entry((*line, finding.kind)).or_insert(finding.detail);
            }
        }
    }
    found
        .into_iter()
        .map(|((line, _), detail)| ConfigHit { line, detail })
        .collect()
}

/// Every finding of one word: the flag that lowers a guarded lint, and a mention of
/// the negative-control feature of `pigeon-crypto` or `pigeon-sdk`.
fn findings(word: &str, next: Option<&str>) -> Vec<Finding> {
    let mut found: Vec<Finding> = flag_finding(word, next).into_iter().collect();
    if word.contains(NEGATIVE_CONTROL_FEATURE) {
        found.push(Finding {
            kind: NEGATIVE_CONTROL_FEATURE.to_owned(),
            detail: format!(
                "`{NEGATIVE_CONTROL_FEATURE}` is named in a build file; the examples behind it must never compile, so only `tests/clippy_disallowed.rs` of pigeon-crypto or pigeon-sdk may turn it on"
            ),
        });
    }
    found
}

/// A flag that lowers a guarded lint: what it is (`kind`, the same for every
/// spelling of it, so the four texts can recognise one flag) and the message.
struct Finding {
    kind: String,
    detail: String,
}

/// What the flag `word` (with the word after it) silences, if it matters.
fn flag_finding(word: &str, next: Option<&str>) -> Option<Finding> {
    if word.contains(CAP_LINTS_FLAG) {
        return cap_finding(word, next);
    }
    let (flag, attached) = ["--allow", "--warn", "--force-warn", "-A", "-W"]
        .iter()
        .find_map(|flag| word.strip_prefix(flag).map(|rest| (*flag, rest)))?;
    let lint = if attached.is_empty() { next? } else { attached };
    is_guarded_flag_lint(lint).then(|| Finding {
        kind: format!("{flag} {lint}"),
        detail: format!("`{flag} {lint}` lowers a guarded lint"),
    })
}

/// The finding for a `cap-lints` word, unless its next word is exactly `forbid`.
fn cap_finding(word: &str, next: Option<&str>) -> Option<Finding> {
    let kind = CAP_LINTS_FLAG.to_owned();
    match next {
        Some(level) if HARMLESS_CAP_LEVELS.contains(&level) => None,
        Some(level) => Some(Finding {
            kind,
            detail: format!(
                "`{word} {level}` can lower every lint, the guarded ones included (only `forbid` may follow `cap-lints`)"
            ),
        }),
        None => Some(Finding {
            kind,
            detail: format!(
                "`{word}` has no level after it and can lower every lint, the guarded ones included (only `forbid` may follow `cap-lints`)"
            ),
        }),
    }
}

fn is_guarded_flag_lint(lint: &str) -> bool {
    match lint.strip_prefix("clippy::") {
        Some(name) => guarded_lint(name).is_some() || is_guarded_group(name),
        None => lint == WARNINGS_GROUP,
    }
}

#[cfg(test)]
mod tests {
    use super::flag_suppressions;

    fn lines(text: &str) -> Vec<usize> {
        flag_suppressions(text).iter().map(|hit| hit.line).collect()
    }

    #[test]
    fn every_way_to_lower_a_guarded_lint_by_flag_is_found() {
        for text in [
            "cargo clippy -- -A clippy::disallowed_types",
            "cargo clippy -- -Aclippy::disallowed_methods",
            "cargo clippy -- --allow clippy::all",
            "cargo clippy -- --allow=clippy::style",
            "cargo clippy -- -W clippy::disallowed_types",
            "cargo clippy -- --warn=clippy::disallowed_methods",
            "cargo clippy -- -A warnings",
            "RUSTFLAGS=\"-Awarnings\" cargo clippy",
            "RUSTFLAGS='-A clippy::all' cargo clippy",
            "rustflags = [\"-A\", \"clippy::disallowed_types\"]",
            "cargo clippy -- --cap-lints allow",
            "cargo clippy -- --cap-lints=warn",
            "cargo build -- --cap-lints",
            // Hyphenated and old names read like rustc reads them.
            "cargo clippy -- -A clippy::disallowed-types",
            "cargo clippy -- -Aclippy::disallowed-methods",
            "cargo clippy -- -A clippy::disallowed_type",
            "cargo clippy -- -A clippy::disallowed-method",
            "ENV RUSTFLAGS=\"-A clippy::disallowed_types\"",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_cap_level_in_a_shell_variable_is_found() {
        for text in [
            "RUSTFLAGS=\"--cap-lints $LEVEL\" cargo build",
            "RUSTFLAGS=\"--cap-lints ${LEVEL}\" cargo build",
            "RUSTFLAGS=\"--cap-lints=$LEVEL\" cargo build",
            "RUSTFLAGS=\"--cap-lints=${LEVEL}\" cargo build",
            "RUSTFLAGS=\"--cap-lints=$(level)\" cargo build",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_cap_flag_joined_by_the_encoded_separator_is_found() {
        for text in [
            "CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=1\\x1f--cap-lints\\x1fallow' cargo build",
            "CARGO_ENCODED_RUSTFLAGS=$'--cap-lints\\x1f$LEVEL' cargo build",
            "CARGO_ENCODED_RUSTFLAGS=\"-Copt-level=1\u{1f}--cap-lints\u{1f}allow\" cargo build",
            "CARGO_ENCODED_RUSTFLAGS=\"--cap-lints\u{1f}${LEVEL}\" cargo build",
            "CARGO_ENCODED_RUSTFLAGS=\"--cap-lints=warn\u{1f}-Copt-level=1\" cargo build",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_word_that_only_contains_the_cap_flag_is_found() {
        for text in [
            "cargo build -- -Zcap-lints=allow",
            "RUSTFLAGS=--cap-lints cargo build",
            "cargo build -- --cap-lints \\\n",
            "cargo build -- --cap-lints \"\"",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn the_cap_flag_at_the_end_of_the_text_or_before_another_flag_is_found() {
        assert_eq!(lines("cargo build -- --cap-lints"), vec![1]);
        assert_eq!(lines("cargo build -- --cap-lints -D warnings"), vec![1]);
    }

    #[test]
    fn forbid_after_the_cap_flag_is_not_a_finding() {
        for text in [
            "cargo build --cap-lints=forbid",
            "CARGO_ENCODED_RUSTFLAGS=\"--cap-lints\u{1f}forbid\" cargo build",
            "cargo build --cap-lints \\\n  forbid",
            "CARGO_ENCODED_RUSTFLAGS=$'--cap-lints\\x1fforbid' cargo build",
        ] {
            assert!(lines(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn deny_after_the_cap_flag_is_a_finding() {
        for text in [
            "cargo build --cap-lints deny",
            "cargo build --cap-lints=deny",
            "RUSTFLAGS=\"--cap-lints=deny\" cargo build",
            "CARGO_ENCODED_RUSTFLAGS=\"--cap-lints\u{1f}deny\" cargo build",
            "CARGO_ENCODED_RUSTFLAGS=$'--cap-lints\\x1fdeny' cargo build",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn force_warn_on_a_guarded_lint_is_found() {
        for text in [
            "cargo build -- -D warnings --force-warn warnings",
            "RUSTFLAGS=\"--force-warn=warnings\" cargo build",
            "RUSTFLAGS='--force-warn warnings' cargo build",
            "cargo build -- --force-warn warnings",
            "cargo clippy -- -D warnings --force-warn clippy::disallowed_types",
            "RUSTFLAGS=\"--force-warn=clippy::all\" cargo clippy",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn force_warn_on_an_unguarded_lint_is_not_a_finding() {
        let text = "cargo build -- --force-warn unused_variables";
        assert!(lines(text).is_empty(), "{text}");
    }

    #[test]
    fn every_numeric_escape_of_the_encoded_separator_is_decoded_before_the_split() {
        for form in [
            "\\x1f",
            "\\x1F",
            "\\037",
            "\\0037",
            "\\u001f",
            "\\u001F",
            "\\U0000001f",
            "\\U0000001F",
            "\\u{1f}",
            "\\u{1F}",
        ] {
            for text in [
                format!(
                    "CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=1{form}-A{form}clippy::disallowed_types' cargo build"
                ),
                format!("CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=1{form}-Awarnings' cargo build"),
                format!(
                    "CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=1{form}--allow{form}warnings' cargo build"
                ),
                format!(
                    "CARGO_ENCODED_RUSTFLAGS=$'-Copt-level=1{form}--allow=warnings' cargo build"
                ),
                format!("CARGO_ENCODED_RUSTFLAGS=$'--cap-lints{form}allow' cargo build"),
                format!("CARGO_ENCODED_RUSTFLAGS=$'--cap-lints{form}deny' cargo build"),
            ] {
                assert_eq!(lines(&text), vec![1], "{text}");
            }
            let harmless =
                format!("CARGO_ENCODED_RUSTFLAGS=$'--cap-lints{form}forbid' cargo build");
            assert!(lines(&harmless).is_empty(), "{harmless}");
        }
    }

    #[test]
    fn a_numeric_escape_inside_a_flag_or_a_lint_name_is_decoded() {
        for text in [
            "cargo build -- $'--cap\\x2dlints allow'",
            "cargo build -- $'-\\x41 clippy::all'",
            "cargo build -- -A $'cl\\x69ppy::all'",
            "cargo build -- -A$'cl\\x69ppy::all'",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn shell_metacharacters_end_a_word() {
        for text in [
            "(cd x; cargo build -- -A warnings)",
            "cargo build -- -Awarnings;",
            "FLAGS=(-A warnings)",
            "cargo build -- --allow warnings|tee log",
            "cargo build -- -Awarnings>log",
            "cargo build -- `echo` -A warnings",
            "cargo build -- -A&warnings",
            "(cargo build -- --cap-lints allow)",
            "cargo build -- --cap-lints allow;",
            "cargo build -- --cap-lints|allow",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn quotes_and_backslashes_do_not_hide_a_cap_word() {
        for text in [
            "RUSTFLAGS=\"--cap-\"\"lints allow\" cargo build",
            "RUSTFLAGS=--cap-'lints' allow cargo build",
            "RUSTFLAGS=--ca\\p-lints allow cargo build",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_shell_join_of_any_flag_is_found_by_the_second_pass() {
        for text in [
            "cargo clippy -- -'A' clippy::disallowed_types",
            "cargo clippy -- -\\A clippy::disallowed_types",
            "cargo clippy -- -A clippy::dis''allowed_types",
            "cargo clippy -- --al\"\"low clippy::all",
            "cargo clippy -- --for'ce'-warn clippy::all",
            "cargo build -- --cap-\\\nlints allow",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_continuation_drops_the_indent_of_the_next_line_when_it_joins_a_spelling() {
        for text in [
            "RUSTFLAGS=\"--cap-\\\n        lints allow\" cargo build",
            "RUSTFLAGS=\"--cap-\\\n\t\tlints allow\" cargo build",
            "cargo clippy -- --al\\\n    low clippy::all",
            "cargo clippy -- -A clippy::dis\\\n    allowed_types",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_redirection_between_a_flag_and_its_value_is_not_part_of_either() {
        for text in [
            "cargo clippy -- --cap-lints >forbid allow",
            "cargo clippy -- --cap-lints <forbid allow",
            "cargo clippy -- --cap-lints >> forbid allow",
            "cargo clippy -- --cap-lints <<EOF allow",
            "cargo clippy -- --cap-lints <<< forbid allow",
            "cargo clippy -- --cap-lints &>forbid allow",
            "cargo clippy -- --cap-lints >&2 allow",
            "cargo clippy -- -A >log clippy::disallowed_types",
            "cargo clippy -- -A 2>log clippy::disallowed_types",
            "cargo clippy -- -A 2>&1 clippy::disallowed_types",
            "cargo clippy -- -Aclippy::all>log",
            "cargo clippy -- -Aclippy::all 2>&1 | tee log",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_digit_inside_a_word_is_not_a_file_descriptor_and_plain_redirections_are_clean() {
        for text in [
            "cargo build -- -A2>log warnings",
            "grep -A 3 warnings >log",
            "cargo build --cap-lints forbid >log",
            "cargo build --cap-lints forbid 2>&1",
            "cargo build --cap-lints=forbid 2>&1 | tee log",
        ] {
            assert!(lines(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_redirect_target_that_spells_a_lint_is_a_finding_by_design() {
        // Text A is read as it is, so `--allow<warnings` reads like `--allow warnings`: a false
        // positive is cheaper than a hole.
        for text in [
            "cargo build -- --allow<warnings",
            "cargo build -- -A >warnings",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_redirection_sign_inside_a_string_does_not_eat_the_flag_behind_it() {
        for text in [
            "RUSTFLAGS=\"-Cmetadata=a> --cap-lints allow\" cargo build",
            "RUSTFLAGS=\"-Cmetadata=a> -A clippy::disallowed_types\" cargo clippy",
            "CARGO_ENCODED_RUSTFLAGS=$'-Cmetadata=a>b\\x1f--cap-lints\\x1fallow' cargo build",
            "CARGO_ENCODED_RUSTFLAGS=$'-Cmetadata=a>b\\x1f-A\\x1fclippy::all' cargo clippy",
            "rustflags = [\"-Cmetadata=a>\",\"--cap-lints\",\"allow\"]",
            "ENV RUSTFLAGS=\"-Cmetadata=a> --cap-lints allow\"",
            "cargo build -- --cap-lints > \\\n  forbid allow",
            "RUSTFLAGS=\"-Cmetadata=a> $BASE\"\"-A warnings\" cargo build",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_backslash_escaped_redirection_sign_is_not_a_redirection() {
        // The adversarial case against removing redirections: the shell passes `x>`, `-A` and
        // the lint as arguments, and a plain removal of `> -A` would hide the flag.
        for text in [
            "echo x\\> -A >log clippy::all",
            "echo x\\> --cap-lints >log allow",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_greater_than_sign_inside_a_string_does_not_hide_a_flag_behind_it() {
        for text in [
            "echo \"a > b\"; cargo build -- -A warnings",
            "printf '%s' 'x>y' && cargo build -- --cap-lints allow",
            "echo a \"b<c\" | cargo build -- --force-warn warnings",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn the_negative_control_feature_is_found_when_quotes_or_a_continuation_join_its_name() {
        for text in [
            "cargo test --features lint-neg''ative-controls",
            "cargo test --features \"lint-neg\"\"ative-controls\"",
            "cargo test --features lint-negative-\\\n    controls",
            "cargo test --features lint-neg\\ative-controls",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_joined_flag_is_reported_on_the_line_it_starts_on() {
        let text = "a\nb\ncargo build -- --cap-\\\nlints allow\nc\ncargo clippy -- -'A' warnings\n";
        assert_eq!(lines(text), vec![3, 6]);
    }

    #[test]
    fn a_quote_or_backslash_inside_a_string_does_not_hide_the_cap_word_behind_it() {
        // The second pass deletes quotes and backslashes; a lone one inside a string must not
        // swallow the flag after it, and the cap is reported once, not once per pass.
        for text in [
            "echo \"it's\"; RUSTFLAGS=--cap-lints allow cargo build",
            "echo 'a\\b' \"c\"; cargo build -- --cap-lints allow",
            "printf '\\x1f' && cargo build -- --cap-lints allow",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn a_cap_flag_on_two_lines_is_reported_once_per_line() {
        let text = "cargo build --cap-lints allow\ncargo build --cap-\"lints\" allow\n";
        assert_eq!(lines(text), vec![1, 2]);
    }

    #[test]
    fn a_flag_split_across_lines_is_found_on_the_line_of_the_flag() {
        for (text, line) in [
            (
                "[build]\nrustflags = [\n  \"-A\",\n  \"clippy::disallowed_types\",\n]\n",
                3,
            ),
            (
                "clippy:\n    cargo clippy -- -A \\\n      clippy::disallowed_types\n",
                2,
            ),
            ("cargo clippy -- --allow \\\n  clippy::all\n", 1),
            ("cargo clippy -- \\\n  -Aclippy::disallowed-methods\n", 2),
        ] {
            assert_eq!(lines(text), vec![line], "{text}");
        }
    }

    #[test]
    fn the_line_of_a_flag_is_reported() {
        assert_eq!(lines("a\nb\ncargo clippy -A warnings\n"), vec![3]);
    }

    #[test]
    fn mentioning_the_negative_control_feature_is_a_finding() {
        for text in [
            "cargo clippy --features lint-negative-controls",
            "cargo test --features pigeon-crypto/lint-negative-controls",
            "cargo build -F lint-negative-controls",
        ] {
            assert_eq!(lines(text), vec![1], "{text}");
        }
    }

    #[test]
    fn denying_flags_and_unrelated_options_are_not_findings() {
        let text = "\
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -- -D clippy::disallowed_types -A clippy::pedantic
cargo clippy -- -W clippy::pedantic
ls -A
grep -A 3 warnings file
sort --allow
-A
";
        assert!(lines(text).is_empty(), "{:?}", flag_suppressions(text));
    }

    #[test]
    fn empty_text_has_no_flag_findings() {
        assert!(lines("").is_empty(), "nothing to find in nothing");
    }
}
