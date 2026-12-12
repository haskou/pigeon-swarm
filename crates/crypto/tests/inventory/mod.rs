// SPDX-License-Identifier: AGPL-3.0-only
//! Builds the list of the public surface of a crate from its source, with `syn`
//! (ADR 0001 section 2.7 rule 1).
//!
//! The list has one normalized line per public item, per field and variant of a
//! public type, per method, and per trait impl or `derive` on a public type
//! (`impl Debug for Seed` is public surface without a `pub` token). It is
//! compared with the checked-in `public_items.txt` in both directions.
//!
//! A `pub use` of a single item is listed as `use <public path>=<source path>`
//! (ADR 0004 section 4 re-exports `pigeon_platform::clock::Clock`). The source
//! is resolved through every `use` alias of the crate, private ones included,
//! and through `self::`, `super::` and `crate::` (`scope`), so
//! `use libsignal as lp; pub use self::lp::Timestamp;` is listed as a
//! re-export of `libsignal::Timestamp` and refused. The line pins only
//! the name and where it comes from; the signature of a re-exported item is
//! defined in the other crate, so `tests/it/public_surface.rs` binds it. Every path
//! in a public signature is resolved the same way and may not reach libsignal,
//! the primitive layer `pigeon_crypto_primitives` or a hash, MAC or KDF crate
//! (`hkdf`, `hmac`, `sha2`, `digest`);
//! a path to a type alias of any visibility is followed into its definition
//! (`type Ts = lp::Timestamp; pub fn f() -> Ts` is refused). Raw identifiers
//! (`r#lp`) name the same binding as plain ones.
//!
//! A trait impl is listed when its self type names a public type, or when the
//! trait is public and the self type is not a private type of the crate (a
//! blanket `impl<T> Local for T`); its generics and its associated types
//! (`{type Item=u32}`) are part of the line, and the types its members name
//! are checked like a public signature. A private type or trait named in a
//! public signature (`<Private as Tr>::Item`, or `-> Private` with an
//! `impl Deref for Private`) brings in every trait impl that names it, and
//! those are checked the same way although they have no line.
//!
//! A method or associated const of an inherent impl with generics carries
//! them in its line (`fn keys::W<T>::get(&self) in impl<T:Clone> where
//! T:Send`), so a changed impl bound changes the list; an impl without
//! generics keeps the plain `fn keys::Seed::parse(..)` line.
//!
//! What the parser refuses instead of guessing, so it cannot pass silently:
//! a source directory without `lib.rs`, a file it cannot parse, a `.rs` file that
//! no `mod` declaration reaches, any `macro_rules!` or macro in item position,
//! a macro in type position of a public signature (`-> m!()`; the never type
//! `!` is a type and passes),
//! a `pub use` with a glob or a group and a `pub extern crate` (it cannot see
//! what they bring in), a path it cannot resolve (`super` above the root, a
//! name no module binds, a name a private glob import might bind, an alias
//! cycle, a type alias cycle), a `pub` item inside a private module, a
//! `#[path]` on a module, a `#[cfg(..)]` other than `#[cfg(test)]` on an item,
//! and a `#[cfg_attr(..)]` that switches anything but lint attributes. Items under `#[cfg(test)]` are not part of the
//! shipped surface and are skipped.

pub mod libsignal_crates;
mod scope;
mod text;
mod walker;

use std::collections::BTreeSet;
use std::path::Path;

use libsignal_crates::{contains_word, names_libsignal};
use walker::Walker;

/// Identifiers that must not appear in a public line: libsignal types.
const FORBIDDEN_IDENTIFIERS: &[&str] = &[
    "PrivateKey",
    "PublicKey",
    "KeyPair",
    "IdentityKeyPair",
    "IdentityKey",
    "AccountEntropyPool",
    "SignalProtocolError",
    "PreKeyBundle",
    "ProtocolAddress",
    "CiphertextMessage",
    "SessionRecord",
];

/// Line prefixes the list format knows.
const KNOWN_KINDS: &[&str] = &[
    "mod ",
    "fn ",
    "struct ",
    "enum ",
    "variant ",
    "field ",
    "trait ",
    "trait-item ",
    "type ",
    "const ",
    "static ",
    "impl ",
    "impl<",
    "derive ",
    "use ",
];

/// Public surface of the crate whose sources are in `src_dir`.
///
/// # Errors
///
/// Any of the refusals in the module documentation.
pub fn build_inventory(src_dir: &Path) -> Result<Vec<String>, String> {
    let lib = src_dir.join("lib.rs");
    if !lib.is_file() {
        return Err(format!("no lib.rs in {}", src_dir.display()));
    }
    let mut walker = Walker::new();
    walker.module(&lib, "", true, true)?;
    walker.collect_orphans(src_dir)?;
    walker.finish()
}

/// Parses the checked-in list: one line per item, `#` comments and blank lines
/// ignored.
///
/// # Errors
///
/// An empty list, a line of an unknown kind or a duplicate line.
pub fn parse_list(text: &str) -> Result<Vec<String>, String> {
    let mut seen = BTreeSet::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let kind_text = line.strip_prefix(text::GATED_PREFIX).unwrap_or(line);
        if !KNOWN_KINDS.iter().any(|kind| kind_text.starts_with(kind)) {
            return Err(format!("line {}: unknown format: {line}", number + 1));
        }
        if !seen.insert(line.to_owned()) {
            return Err(format!("line {}: duplicate entry: {line}", number + 1));
        }
    }
    if seen.is_empty() {
        return Err("the list has no entries".to_owned());
    }
    Ok(seen.into_iter().collect())
}

/// No public line may name a libsignal type or crate (a crate of
/// `tests/fixtures/libsignal_crates.txt`, or any name containing `libsignal`)
/// or the primitive layer `pigeon_crypto_primitives`.
///
/// # Errors
///
/// The first offending line.
pub fn check_no_libsignal_types(lines: &[String]) -> Result<(), String> {
    for line in lines {
        if names_libsignal(line) {
            return Err(format!("mentions libsignal: {line}"));
        }
        if contains_word(line, "pigeon_crypto_primitives") {
            return Err(format!("mentions the primitive layer: {line}"));
        }
        let hit = line
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .find(|word| FORBIDDEN_IDENTIFIERS.contains(word));
        if let Some(word) = hit {
            return Err(format!("names the libsignal type {word}: {line}"));
        }
    }
    Ok(())
}

/// Compares the source with the list in both directions and checks the types.
///
/// # Errors
///
/// A message listing what is new in the source, what is stale in the list, or
/// why one of the two could not be read.
pub fn check(src_dir: &Path, list_text: &str) -> Result<Vec<String>, String> {
    let actual = build_inventory(src_dir)?;
    let listed = parse_list(list_text)?;
    check_no_libsignal_types(&actual)?;
    let actual_set: BTreeSet<_> = actual.iter().cloned().collect();
    let listed_set: BTreeSet<_> = listed.iter().cloned().collect();
    let new: Vec<_> = actual_set.difference(&listed_set).collect();
    let stale: Vec<_> = listed_set.difference(&actual_set).collect();
    if new.is_empty() && stale.is_empty() {
        return Ok(actual);
    }
    Err(format!(
        "public surface differs from the list.\nNEW in the source (add to public_items.txt after a security review):\n{}\nSTALE in the list (no such item):\n{}\n",
        new.iter()
            .map(|l| format!("  {l}"))
            .collect::<Vec<_>>()
            .join("\n"),
        stale
            .iter()
            .map(|l| format!("  {l}"))
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}
