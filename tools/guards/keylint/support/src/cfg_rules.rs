// SPDX-License-Identifier: AGPL-3.0-only
//! The closed set of `cfg` predicates the key adapter may use (PS-796 criterion 11, SL-PS785-rescope):
//! `test`, the feature `test-support`, and `pigeon_keys_audit` in one fixed place, combined with `all`,
//! `any` and `not`. Any other predicate (`debug_assertions`, `target_os`, another feature, an
//! unreadable form) makes a branch of the adapter that only some builds compile, and a branch that the
//! four analysed units (default or all features, normal or `--test`) do not all see is a branch the
//! lint cannot vouch for. The default-feature workspace runs are unified with `test-support` through the
//! dev-dependency of the crate on itself; the shipped branch `not(feature = "test-support")` is compiled by
//! the audit pass of the library alone and by the product rows (PS-964).
//!
//! The driver turns the token stream of every `cfg(...)`, `cfg_attr(...)` and `cfg!(...)` it finds in a
//! file of `src/keys` (parsed with the compiler's parser, every branch, also macro bodies) into text and
//! asks this module; the judgement needs no compiler and has unit tests.

/// The one cfg atom that is not a build condition but the switch of the audit clippy pass.
pub const AUDIT_ATOM: &str = "pigeon_keys_audit";

/// The feature the adapter's test helpers sit behind.
pub const ALLOWED_FEATURE: &str = "test-support";

/// A parsed `cfg` predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    /// A bare name: `test`, `unix`, `pigeon_keys_audit`.
    Name(String),
    /// `key = "value"`.
    Pair(String, String),
    /// `all(...)`.
    All(Vec<Predicate>),
    /// `any(...)`.
    Any(Vec<Predicate>),
    /// `not(...)`.
    Not(Box<Predicate>),
    /// Anything this parser does not read (a metavariable, a literal, a stray token): refused.
    Unreadable(String),
}

/// Parses predicate text (the tokens inside `cfg(...)`).
#[must_use]
pub fn parse(text: &str) -> Predicate {
    let mut parser = Parser {
        text: text.trim(),
        at: 0,
    };
    let predicate = parser.predicate();
    parser.skip_space();
    if parser.at == parser.text.len() {
        predicate
    } else {
        Predicate::Unreadable(text.trim().to_owned())
    }
}

struct Parser<'text> {
    text: &'text str,
    at: usize,
}

impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.text[self.at..]
    }

    fn skip_space(&mut self) {
        while self.rest().starts_with(char::is_whitespace) {
            self.at += 1;
        }
    }

    fn eat(&mut self, character: char) -> bool {
        self.skip_space();
        if self.rest().starts_with(character) {
            self.at += character.len_utf8();
            true
        } else {
            false
        }
    }

    fn identifier(&mut self) -> Option<String> {
        self.skip_space();
        let length = self
            .rest()
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest().len());
        let first_is_digit = self.rest().starts_with(|c: char| c.is_ascii_digit());
        if length == 0 || first_is_digit {
            return None;
        }
        let name = self.rest()[..length].to_owned();
        self.at += length;
        Some(name)
    }

    fn string(&mut self) -> Option<String> {
        self.skip_space();
        let body = self.rest().strip_prefix('"')?;
        let end = body.find('"')?;
        let value = body[..end].to_owned();
        if value.contains('\\') {
            return None;
        }
        self.at += end + 2;
        Some(value)
    }

    fn list(&mut self) -> Option<Vec<Predicate>> {
        if !self.eat('(') {
            return None;
        }
        let mut items = Vec::new();
        loop {
            if self.eat(')') {
                return Some(items);
            }
            items.push(self.predicate());
            if !self.eat(',') && !self.rest().trim_start().starts_with(')') {
                return None;
            }
        }
    }

    fn predicate(&mut self) -> Predicate {
        let start = self.at;
        let unreadable = |parser: &mut Self| {
            let text = parser.text[start..].trim().to_owned();
            parser.at = parser.text.len();
            Predicate::Unreadable(text)
        };
        let Some(name) = self.identifier() else {
            return unreadable(self);
        };
        if self.eat('=') {
            return match self.string() {
                Some(value) => Predicate::Pair(name, value),
                None => unreadable(self),
            };
        }
        let combinator = matches!(name.as_str(), "all" | "any" | "not");
        if combinator && self.rest().trim_start().starts_with('(') {
            let Some(items) = self.list() else {
                return unreadable(self);
            };
            return match name.as_str() {
                "all" => Predicate::All(items),
                "any" => Predicate::Any(items),
                _ => match <[Predicate; 1]>::try_from(items) {
                    Ok([only]) => Predicate::Not(Box::new(only)),
                    Err(_) => unreadable(self),
                },
            };
        }
        Predicate::Name(name)
    }
}

/// What stands directly after a `cfg` or `cfg_attr` identifier in a token stream of `src/keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follower {
    /// A parenthesis group: `cfg(...)`.
    ParenthesisGroup,
    /// `!` and then a parenthesis group: `cfg!(...)`.
    BangThenParenthesisGroup,
    /// The end of the token stream (or of the enclosing group).
    End,
    /// Anything else: a `$` metavariable, `,`, `=`, another group kind, a bare `!`.
    Other,
}

/// Positive rule for the identifiers `cfg` and `cfg_attr` (PS-796 SL-PS796-r4 N1): in every token stream
/// of `src/keys` (attribute arguments, macro arguments, `macro_rules!` bodies and matchers) each one must
/// be directly followed by a parenthesis group the closed set can read (`cfg!(...)` only for `cfg`).
/// Anything else is an error, because the predicate arrives from somewhere this lint cannot read: a
/// `$p:tt` metavariable (`#[cfg $p]`), an attribute name passed as an argument (`m!(cfg, ...)`).
/// Returns the problem, or `None` when the form is readable.
#[must_use]
pub fn follower_problem(name: &str, follower: Follower) -> Option<String> {
    let readable = match follower {
        Follower::ParenthesisGroup => true,
        Follower::BangThenParenthesisGroup => name == "cfg",
        Follower::End | Follower::Other => false,
    };
    (!readable).then(|| {
        format!(
            "`{name}` is not directly followed by a parenthesis group, so its predicate cannot be read; write `{name}(...)` in full (a predicate forwarded through a macro is outside the closed set)"
        )
    })
}

/// Positive rule for attributes inside a `macro_rules!` body of `src/keys`: the path of an attribute
/// must not start with `$`, because the attribute name (`cfg`) would then arrive from the macro call and
/// the body shows no `cfg` identifier.
#[must_use]
pub fn body_attribute_problem(path_starts_with_dollar: bool) -> Option<String> {
    path_starts_with_dollar.then(|| {
        "an attribute inside a `macro_rules!` body starts with `$`: the attribute name (`cfg`) would come from the macro call and its predicate cannot be read".to_owned()
    })
}

/// The reasons a predicate leaves the closed set (empty: it is inside). `pigeon_keys_audit` is outside
/// the set here: the one allowed place for it is checked by [`is_audit_gate`] before this is asked.
#[must_use]
pub fn problems(predicate: &Predicate) -> Vec<String> {
    let mut found = Vec::new();
    collect(predicate, &mut found);
    found
}

fn collect(predicate: &Predicate, found: &mut Vec<String>) {
    match predicate {
        Predicate::Name(name) if name == "test" => {}
        Predicate::Name(name) if name == AUDIT_ATOM => found.push(format!(
            "`{AUDIT_ATOM}` is only allowed in the one `cfg_attr(not({AUDIT_ATOM}), allow(...))` of keys/mod.rs"
        )),
        Predicate::Name(name) => found.push(format!("the cfg name `{name}` is outside the closed set (test, feature = \"{ALLOWED_FEATURE}\")")),
        Predicate::Pair(key, value) if key == "feature" && value == ALLOWED_FEATURE => {}
        Predicate::Pair(key, value) => found.push(format!(
            "the cfg `{key} = \"{value}\"` is outside the closed set (test, feature = \"{ALLOWED_FEATURE}\")"
        )),
        Predicate::All(items) | Predicate::Any(items) => {
            for item in items {
                collect(item, found);
            }
        }
        Predicate::Not(inner) => collect(inner, found),
        Predicate::Unreadable(text) => found.push(format!(
            "the cfg predicate `{text}` cannot be read, so it is outside the closed set"
        )),
    }
}

/// True for exactly `not(pigeon_keys_audit)`: the predicate of the one attribute that may mention the
/// audit atom.
#[must_use]
pub fn is_audit_gate(predicate: &Predicate) -> bool {
    matches!(predicate, Predicate::Not(inner) if **inner == Predicate::Name(AUDIT_ATOM.to_owned()))
}

/// The lints the gate may switch off, and nothing else (the `disallowed-*` rows of PS-785).
pub const GATE_LINTS: [&str; 2] = ["clippy::disallowed_types", "clippy::disallowed_methods"];

/// Judges the rest of a `cfg_attr` (the text after its first top-level comma): exactly one
/// `allow(<GATE_LINTS>, reason = "...")`, each lint once.
#[must_use]
pub fn is_gate_allow(text: &str) -> bool {
    let text = text.trim();
    let Some(body) = text
        .strip_prefix("allow")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix('('))
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return false;
    };
    let mut lints: Vec<String> = Vec::new();
    let mut reason = false;
    for part in split_top_level(body) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(value) = part.strip_prefix("reason").map(str::trim_start) {
            let literal = value.strip_prefix('=').map(str::trim);
            let is_text = literal.is_some_and(|l| {
                l.len() >= 2
                    && l.starts_with('"')
                    && l.ends_with('"')
                    && !l[1..l.len() - 1].contains('"')
            });
            if reason || !is_text {
                return false;
            }
            reason = true;
        } else {
            lints.push(part.split_whitespace().collect::<String>());
        }
    }
    lints.sort();
    let mut expected: Vec<String> = GATE_LINTS.iter().map(|lint| (*lint).to_owned()).collect();
    expected.sort();
    lints == expected
}

/// Splits `text` at the commas that are not inside brackets or a string.
#[must_use]
pub fn split_top_level(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut in_string, mut start) = (0_u32, false, 0);
    for (index, character) in text.char_indices() {
        match character {
            '"' => in_string = !in_string,
            '(' | '[' | '{' if !in_string => depth += 1,
            ')' | ']' | '}' if !in_string => depth = depth.saturating_sub(1),
            ',' if !in_string && depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outside(text: &str) -> bool {
        !problems(&parse(text)).is_empty()
    }

    #[test]
    fn the_closed_set_passes_alone_and_combined() {
        for text in [
            "test",
            "feature = \"test-support\"",
            "all(test, feature = \"test-support\")",
            "not(test)",
            "any(test, not(feature = \"test-support\"))",
            "all()",
        ] {
            assert!(!outside(text), "{text}");
        }
    }

    #[test]
    fn every_predicate_outside_the_set_is_reported() {
        for text in [
            "debug_assertions",
            "unix",
            "target_os = \"linux\"",
            "feature = \"other\"",
            "all(test, debug_assertions)",
            "not(any(test, windows))",
            "$predicate",
            "true",
            "feature = test",
            "not(test, unix)",
            "test test",
            "feature = \"a\\\"b\"",
            "all(test",
            "",
        ] {
            assert!(outside(text), "{text}");
        }
    }

    #[test]
    fn the_audit_atom_is_outside_the_set_wherever_it_is_asked_but_the_gate_form() {
        for text in [
            "pigeon_keys_audit",
            "all(test, pigeon_keys_audit)",
            "not(not(pigeon_keys_audit))",
            "any(pigeon_keys_audit)",
        ] {
            assert!(outside(text), "{text}");
            assert!(
                !is_audit_gate(&parse(text)) || text == "not(pigeon_keys_audit)",
                "{text}"
            );
        }
        assert!(is_audit_gate(&parse("not(pigeon_keys_audit)")));
        assert!(is_audit_gate(&parse("not( pigeon_keys_audit )")));
        assert!(!is_audit_gate(&parse("pigeon_keys_audit")));
        assert!(!is_audit_gate(&parse("not(all(pigeon_keys_audit))")));
    }

    #[test]
    fn the_gate_allow_is_exactly_the_two_lints_with_a_reason() {
        assert!(is_gate_allow(
            "allow(clippy::disallowed_types, clippy::disallowed_methods, reason = \"the adapter\")"
        ));
        assert!(is_gate_allow(
            " allow( clippy::disallowed_methods ,clippy::disallowed_types, reason=\"x, y\" ) "
        ));
        for text in [
            "allow(clippy::disallowed_types, reason = \"x\")",
            "allow(clippy::disallowed_types, clippy::disallowed_methods, clippy::unwrap_used, reason = \"x\")",
            "allow(clippy::disallowed_types, clippy::disallowed_methods, reason = x)",
            "allow(clippy::disallowed_types, clippy::disallowed_methods, reason = \"a\", reason = \"b\")",
            "expect(clippy::disallowed_types, clippy::disallowed_methods, reason = \"x\")",
            "allow(clippy::disallowed_types, clippy::disallowed_types, reason = \"x\")",
            "allow(clippy::disallowed_types, clippy::disallowed_methods, reason = \"x\") , allow(unused)",
            "allow",
        ] {
            assert!(!is_gate_allow(text), "{text}");
        }
    }

    #[test]
    fn a_cfg_name_must_be_followed_by_a_readable_group() {
        for name in ["cfg", "cfg_attr"] {
            assert_eq!(follower_problem(name, Follower::ParenthesisGroup), None);
            for follower in [Follower::End, Follower::Other] {
                assert!(
                    follower_problem(name, follower).is_some(),
                    "{name} {follower:?}"
                );
            }
        }
        // `cfg!(...)` is the macro of `cfg`; `cfg_attr!` is no such thing.
        assert_eq!(
            follower_problem("cfg", Follower::BangThenParenthesisGroup),
            None
        );
        assert!(follower_problem("cfg_attr", Follower::BangThenParenthesisGroup).is_some());
    }

    #[test]
    fn a_body_attribute_that_starts_with_a_dollar_is_a_problem() {
        assert!(body_attribute_problem(true).is_some());
        assert_eq!(body_attribute_problem(false), None);
    }

    #[test]
    fn top_level_commas_split_outside_brackets_and_strings() {
        assert_eq!(
            split_top_level("a, b(c, d), \"e, f\""),
            vec!["a", " b(c, d)", " \"e, f\""]
        );
    }
}
