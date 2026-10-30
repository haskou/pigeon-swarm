// SPDX-License-Identifier: AGPL-3.0-only
//! The `doc(cfg)` conditions of sysroot items and their value on each triple
//! of the matrix (condition C3 of SL-PS771H).
//!
//! The sysroot JSON is the host's, built with `--cfg doc`, so it shows the
//! platform modules of every target (`std::os::windows::fs`, the `darwin`
//! extension traits on `std::fs::Metadata`). Each such item carries the
//! condition it exists under as `#[doc(cfg(...))]`, on the item or on a
//! module of its path. An entry takes the conjunction of those conditions;
//! evaluating it per triple gives the per-target expectation, so the block
//! tags the entry with the triples it exists on and no consumer needs
//! `allow-invalid`. A predicate this reader does not know stops the run: a
//! condition that cannot be decided must not turn into "present everywhere".

pub mod trace;

use std::collections::BTreeMap;

/// A parsed `cfg` predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    /// `unix`, `windows`.
    Flag(String),
    /// `target_os = "linux"`.
    Pair(String, String),
    /// `all(...)`.
    All(Vec<Predicate>),
    /// `any(...)`.
    Any(Vec<Predicate>),
    /// `not(...)`.
    Not(Box<Predicate>),
}

/// The values of the `cfg` names on one triple.
struct Facts(BTreeMap<&'static str, &'static str>);

/// `(triple, os, family, vendor, env, arch, pointer width)` of the matrix.
const TRIPLES: [(&str, &str, &str, &str, &str, &str, &str); 9] = [
    (
        "x86_64-unknown-linux-gnu",
        "linux",
        "unix",
        "unknown",
        "gnu",
        "x86_64",
        "64",
    ),
    (
        "aarch64-unknown-linux-gnu",
        "linux",
        "unix",
        "unknown",
        "gnu",
        "aarch64",
        "64",
    ),
    (
        "x86_64-pc-windows-msvc",
        "windows",
        "windows",
        "pc",
        "msvc",
        "x86_64",
        "64",
    ),
    (
        "aarch64-pc-windows-msvc",
        "windows",
        "windows",
        "pc",
        "msvc",
        "aarch64",
        "64",
    ),
    (
        "x86_64-apple-darwin",
        "macos",
        "unix",
        "apple",
        "",
        "x86_64",
        "64",
    ),
    (
        "aarch64-apple-darwin",
        "macos",
        "unix",
        "apple",
        "",
        "aarch64",
        "64",
    ),
    (
        "aarch64-linux-android",
        "android",
        "unix",
        "unknown",
        "",
        "aarch64",
        "64",
    ),
    (
        "aarch64-apple-ios",
        "ios",
        "unix",
        "apple",
        "",
        "aarch64",
        "64",
    ),
    (
        "wasm32-unknown-unknown",
        "unknown",
        "wasm",
        "unknown",
        "",
        "wasm32",
        "32",
    ),
];

fn facts(triple: &str) -> Result<Facts, String> {
    let (_, os, family, vendor, env, arch, width) = TRIPLES
        .iter()
        .find(|row| row.0 == triple)
        .ok_or_else(|| format!("`{triple}` is not a triple of the matrix"))?;
    Ok(Facts(BTreeMap::from([
        ("target_os", *os),
        ("target_family", *family),
        ("target_vendor", *vendor),
        ("target_env", *env),
        ("target_arch", *arch),
        ("target_pointer_width", *width),
        ("target_endian", "little"),
    ])))
}

/// `(target_os, target_family)` of a triple of the matrix.
///
/// # Errors
/// If the triple is not in the matrix.
pub fn os_and_family(triple: &str) -> Result<(&'static str, &'static str), String> {
    TRIPLES
        .iter()
        .find(|row| row.0 == triple)
        .map(|row| (row.1, row.2))
        .ok_or_else(|| format!("`{triple}` is not a triple of the matrix"))
}

impl Predicate {
    /// Parses the text inside `cfg(...)`.
    ///
    /// # Errors
    /// If the text is not a predicate of the supported forms.
    pub fn parse(text: &str) -> Result<Predicate, String> {
        let mut parser = Parser {
            rest: text.trim(),
            source: text,
        };
        let predicate = parser.predicate()?;
        if parser.rest.is_empty() {
            Ok(predicate)
        } else {
            Err(format!("`{text}`: unexpected `{}`", parser.rest))
        }
    }

    /// Whether the predicate holds on `triple`.
    ///
    /// # Errors
    /// If it names a `cfg` this reader does not know, or the triple is not in the matrix.
    pub fn holds_on(&self, triple: &str) -> Result<bool, String> {
        self.eval(&facts(triple)?)
    }

    fn eval(&self, facts: &Facts) -> Result<bool, String> {
        match self {
            Predicate::Flag(name) => match name.as_str() {
                // The sysroot JSON is a `--cfg doc` build; the target is not.
                "doc" => Ok(false),
                "unix" => Ok(facts.0["target_family"] == "unix"),
                "windows" => Ok(facts.0["target_family"] == "windows"),
                other => Err(format!("unknown cfg `{other}`")),
            },
            Predicate::Pair(name, value) => facts
                .0
                .get(name.as_str())
                .map(|known| known == value)
                .ok_or_else(|| format!("unknown cfg `{name}`")),
            Predicate::All(parts) => {
                let mut all = true;
                for part in parts {
                    all &= part.eval(facts)?;
                }
                Ok(all)
            }
            Predicate::Any(parts) => {
                let mut any = false;
                for part in parts {
                    any |= part.eval(facts)?;
                }
                Ok(any)
            }
            Predicate::Not(inner) => Ok(!inner.eval(facts)?),
        }
    }
}

/// Whether every condition of the conjunction `all_of` holds on `triple`.
///
/// # Errors
/// As [`Predicate::parse`] and [`Predicate::holds_on`].
pub fn conjunction_holds(all_of: &[String], triple: &str) -> Result<bool, String> {
    for text in all_of {
        if !Predicate::parse(text)?.holds_on(triple)? {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Parser<'a> {
    rest: &'a str,
    source: &'a str,
}

impl Parser<'_> {
    fn predicate(&mut self) -> Result<Predicate, String> {
        let name = self.word();
        if name.is_empty() {
            return Err(format!("`{}`: a predicate is missing", self.source));
        }
        if self.eat('(') {
            let mut parts = Vec::new();
            while !self.eat(')') {
                parts.push(self.predicate()?);
                self.eat(',');
            }
            return match name.as_str() {
                "all" => Ok(Predicate::All(parts)),
                "any" => Ok(Predicate::Any(parts)),
                "not" if parts.len() == 1 => Ok(Predicate::Not(Box::new(parts.remove(0)))),
                other => Err(format!("`{}`: unknown combinator `{other}`", self.source)),
            };
        }
        if self.eat('=') {
            let value = self.quoted()?;
            return Ok(Predicate::Pair(name, value));
        }
        Ok(Predicate::Flag(name))
    }

    fn word(&mut self) -> String {
        self.rest = self.rest.trim_start();
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        word.to_owned()
    }

    fn eat(&mut self, expected: char) -> bool {
        self.rest = self.rest.trim_start();
        match self.rest.strip_prefix(expected) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn quoted(&mut self) -> Result<String, String> {
        self.rest = self.rest.trim_start();
        let body = self
            .rest
            .strip_prefix('"')
            .and_then(|rest| rest.split_once('"'))
            .ok_or_else(|| format!("`{}`: a value is not a quoted string", self.source))?;
        self.rest = body.1;
        Ok(body.0.to_owned())
    }
}

#[cfg(test)]
mod tests;
