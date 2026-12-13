// SPDX-License-Identifier: AGPL-3.0-only
//! Text helpers of the inventory: normalized token text, attribute checks and
//! the paths named in a token stream.

use std::collections::HashSet;

use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::{Attribute, Meta, Token, Type, Visibility};

/// Removes the whitespace of a token stream except between two identifier
/// characters, so the lines are short and stable.
pub(super) fn compact(tokens: &impl ToTokens) -> String {
    let text = tokens.to_token_stream().to_string();
    let chars: Vec<char> = text.chars().collect();
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = String::new();
    for (index, c) in chars.iter().enumerate() {
        if *c == ' ' {
            let before = index.checked_sub(1).and_then(|i| chars.get(i));
            let after = chars.get(index + 1);
            if matches!((before, after), (Some(b), Some(a)) if is_word(*b) && is_word(*a)) {
                out.push(' ');
            }
        } else {
            out.push(*c);
        }
    }
    // rustfmt adds a trailing comma when it wraps a long signature or a variant's
    // field list; it is not surface.
    out.replace(",)", ")")
        .replace(",}", "}")
        .replace(",]", "]")
        .replace(",>", ">")
}

fn is_cfg_test(attribute: &Attribute) -> bool {
    attribute.path().is_ident("cfg") && compact(&attribute.meta) == "cfg(test)"
}

/// The `cfg` of the one Cargo feature that gates public items for tests:
/// `test-support` of `pigeon-crypto`, normalized by [`compact`].
const TEST_SUPPORT_CFG: &str = "cfg(feature=\"test-support\")";

/// The same gate widened to the crate's own unit tests, in this one spelling
/// (the Argon2 group check runs in `cfg(test)` and in the feature build). It
/// compiles in the feature build, so it is the `test-support` gate.
const TEST_OR_TEST_SUPPORT_CFG: &str = "cfg(any(test,feature=\"test-support\"))";

/// Whether `attribute` is the `test-support` gate. Its items are public in the
/// dev-only feature build, so they are listed as surface: a signature added
/// behind the feature is reviewed like any other.
fn is_cfg_test_support(attribute: &Attribute) -> bool {
    attribute.path().is_ident("cfg")
        && matches!(
            compact(&attribute.meta).as_str(),
            TEST_SUPPORT_CFG | TEST_OR_TEST_SUPPORT_CFG
        )
}

/// Whether `attributes` carry the `test-support` gate (either accepted
/// spelling): the item is public only in the dev-only feature build, and its
/// list line says so ([`GATED_PREFIX`]).
pub(super) fn is_gated(attributes: &[Attribute]) -> bool {
    attributes.iter().any(is_cfg_test_support)
}

/// The prefix of the list line of an item that exists only with the
/// `test-support` feature, so dropping or moving a gate changes the list.
pub(super) const GATED_PREFIX: &str = "test-support ";

/// Attributes a `cfg_attr` may switch on: lint levels change no surface.
const LINT_ATTRIBUTES: &[&str] = &["allow", "expect", "warn", "deny"];

/// Refuses a `cfg_attr` whose payload is anything but lint attributes: it could
/// switch on a `derive`, a `path` or a `cfg` the parser would not see
/// (`src/password.rs` uses `cfg_attr(not(test), allow(..))`).
fn check_cfg_attr(attribute: &Attribute, what: &str) -> Result<(), String> {
    let refused = || {
        format!(
            "unsupported `{}` on {what}: a cfg_attr may only switch lint attributes ({})",
            compact(&attribute.meta),
            LINT_ATTRIBUTES.join(", ")
        )
    };
    let metas = attribute
        .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        .map_err(|_| refused())?;
    // The first entry is the predicate; every other one is a switched attribute.
    let payload_is_lints = metas.iter().skip(1).all(|meta| {
        LINT_ATTRIBUTES
            .iter()
            .any(|lint| meta.path().is_ident(lint))
    });
    if metas.is_empty() || !payload_is_lints {
        return Err(refused());
    }
    Ok(())
}

/// Whether `attributes` mark the item as test-only; errors on any other `cfg`
/// and on a `cfg_attr` that switches more than lint attributes.
///
/// A `#[cfg(test)]` item is not compiled into the shipped crate, so it adds no
/// surface and its callers return `Ok` without a line. A `test-support` item is
/// not skipped: it is public in the dev-only feature build, so it is listed
/// like an unconditional item.
pub(super) fn test_only(attributes: &[Attribute], what: &str) -> Result<bool, String> {
    let mut skip = false;
    for attribute in attributes {
        if is_cfg_test(attribute) {
            skip = true;
        } else if attribute.path().is_ident("cfg_attr") {
            check_cfg_attr(attribute, what)?;
        } else if attribute.path().is_ident("cfg") && !is_cfg_test_support(attribute) {
            return Err(format!(
                "unsupported `{}` on {what}: only #[cfg(test)], #[cfg(feature = \"test-support\")] and #[cfg(any(test, feature = \"test-support\"))] are understood",
                compact(&attribute.meta)
            ));
        }
    }
    Ok(skip)
}

/// The trait names of every `#[derive(..)]` on an item.
///
/// # Errors
///
/// A `derive` attribute that does not parse as a list of paths.
pub(super) fn derives(attributes: &[Attribute]) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for attribute in attributes {
        if attribute.path().is_ident("derive") {
            attribute
                .parse_nested_meta(|meta| {
                    if let Some(last) = meta.path.segments.last() {
                        names.push(last.ident.to_string());
                    }
                    Ok(())
                })
                .map_err(|e| format!("unparseable derive `{}`: {e}", compact(&attribute.meta)))?;
        }
    }
    Ok(names)
}

/// Whether the visibility is plain `pub`; `pub(crate)`, `pub(super)` and
/// `pub(in ..)` do not leave the crate.
pub(super) fn is_public(visibility: &Visibility) -> bool {
    match visibility {
        Visibility::Public(_) => true,
        Visibility::Restricted(_) | Visibility::Inherited => false,
    }
}

/// The self type of an impl as text, refusing a macro anywhere in it.
///
/// # Errors
///
/// A macro in type position (`impl T for m!()`, `Box<m!()>`): the parser
/// cannot see which type it names.
pub(super) fn self_type_text(ty: &Type) -> Result<String, String> {
    let text = compact(ty);
    if matches!(ty, Type::Macro(_) | Type::Verbatim(_)) || text.contains('!') {
        return Err(format!("macro or unparsed self type in an impl: {text}"));
    }
    Ok(text)
}

/// The path of the first macro invocation in `text` (normalized by
/// [`compact`]), such as `m` in `Vec<m!()>` or `a::m` in `[u8; a::m![]]`.
///
/// A macro call is `path ! delimited-group` (Rust reference, "Macro
/// invocation"), and [`compact`] drops the spaces around `!`, so a call is an
/// identifier character, `!`, then `(`, `[` or `{`. The never type `!` is
/// never written right after an identifier and before an opening delimiter
/// (`-> !`, `fn() -> !`, `&mut !`), so it is not taken for a macro; neither is
/// `!=` in a const expression.
pub(super) fn macro_in(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let is_path_char = |c: char| c.is_alphanumeric() || c == '_' || c == ':' || c == '#';
    for (index, &c) in chars.iter().enumerate() {
        let after_word = index
            .checked_sub(1)
            .and_then(|before| chars.get(before))
            .is_some_and(|&before| before.is_alphanumeric() || before == '_');
        let opens_group = matches!(chars.get(index + 1), Some('(' | '[' | '{'));
        if c == '!' && after_word && opens_group {
            let start = chars[..index]
                .iter()
                .rposition(|&before| !is_path_char(before))
                .map_or(0, |position| position + 1);
            return Some(chars[start..index].iter().collect());
        }
    }
    None
}

/// Whether `text` names one of `names` as a whole identifier.
pub(super) fn mentions_any(text: &str, names: &HashSet<String>) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|word| names.contains(word))
}

/// A path as written in the source: an optional leading `::` and its segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WrittenPath {
    /// The path starts with `::` (an extern crate in edition 2018 and later).
    pub(super) leading_colon: bool,
    /// The identifiers between the `::` separators.
    pub(super) segments: Vec<String>,
}

impl WrittenPath {
    /// The path as source text.
    pub(super) fn text(&self) -> String {
        let joined = self.segments.join("::");
        if self.leading_colon {
            format!("::{joined}")
        } else {
            joined
        }
    }
}

/// Every path (`a::b::C`, `::x::Y`, `Name`) named in `text`, normalized by
/// [`compact`]. A lifetime's
/// name is not a path.
///
/// The scan reads the normalized text on purpose: it sees every path of a
/// signature (argument and return types, generic bounds, where clauses, array
/// lengths) without matching each `syn::Type` variant, so a new type syntax
/// cannot hide a path from it. A number (an array length) comes out as a
/// one-segment path that resolves to nothing local, which is harmless.
pub(super) fn paths_in(text: &str) -> Vec<WrittenPath> {
    let chars: Vec<char> = text.chars().collect();
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    let mut current: Option<WrittenPath> = None;
    let mut index = 0;
    while let Some(&c) = chars.get(index) {
        if is_word(c) {
            // `r#lp` names the same binding as `lp`: drop the raw prefix.
            let raw = c == 'r'
                && chars.get(index + 1) == Some(&'#')
                && chars.get(index + 2).copied().is_some_and(is_word);
            if raw {
                index += 2;
            }
            let start = index;
            while chars.get(index).copied().is_some_and(is_word) {
                index += 1;
            }
            let word: String = chars[start..index].iter().collect();
            let after_apostrophe = !raw && start > 0 && chars[start - 1] == '\'';
            if !after_apostrophe {
                current
                    .get_or_insert_with(|| WrittenPath {
                        leading_colon: false,
                        segments: Vec::new(),
                    })
                    .segments
                    .push(word);
            }
            continue;
        }
        let colons = chars[index..].iter().take_while(|&&x| x == ':').count();
        index += colons.max(1);
        let continues = colons == 2 && current.is_some();
        if continues {
            continue;
        }
        if let Some(path) = current.take() {
            found.push(path);
        }
        // `::x` at the start of a path, also right after a bound's `:` (`T:::x`).
        if colons == 2 || colons == 3 {
            current = Some(WrittenPath {
                leading_colon: true,
                segments: Vec::new(),
            });
        }
    }
    if let Some(path) = current.take() {
        found.push(path);
    }
    found.retain(|path| !path.segments.is_empty());
    found
}

#[cfg(test)]
mod tests {
    use super::{WrittenPath, macro_in, paths_in};

    #[test]
    fn macro_in_finds_a_call_with_any_delimiter_and_path() {
        assert_eq!(macro_in("Vec<m!()>").as_deref(), Some("m"));
        assert_eq!(macro_in("[u8;a::m![]]").as_deref(), Some("a::m"));
        assert_eq!(macro_in("&r#m!{}").as_deref(), Some("r#m"));
    }

    #[test]
    fn macro_in_accepts_the_never_type_and_not_equal() {
        for text in [
            "!",
            "fn()->!",
            "&mut!",
            "F:Fn()->!",
            "[u8;{N!=0}]",
            "->! (u8,u8)",
        ] {
            assert_eq!(macro_in(text), None, "{text}");
        }
    }

    fn texts(text: &str) -> Vec<String> {
        paths_in(text).iter().map(WrittenPath::text).collect()
    }

    #[test]
    fn paths_in_splits_a_signature_into_its_paths() {
        assert_eq!(
            texts("&self::lp::X Result<Vec<u8>,crate::E>"),
            ["self::lp::X", "Result", "Vec", "u8", "crate::E"]
        );
    }

    #[test]
    fn paths_in_keeps_a_leading_colon_also_after_a_bound_colon() {
        assert_eq!(texts("T:::core::X ::y::Z"), ["T", "::core::X", "::y::Z"]);
    }

    #[test]
    fn paths_in_skips_lifetime_names() {
        assert_eq!(texts("&'a mut Thing<'static>"), ["mut", "Thing"]);
    }

    #[test]
    fn paths_in_ends_a_path_at_a_turbofish() {
        assert_eq!(texts("Vec::<lp::X>"), ["Vec", "lp::X"]);
    }
}
