// SPDX-License-Identifier: AGPL-3.0-only
//! The exempt change of ADR 0027 section 2.3 is reachable only from the gated
//! operations (card C2; review SL-PS804 M3). The types hold most of it: the
//! A9 listing is exempt only through the `OfferedListing` witness that step
//! four alone makes (trybuild `offered_listing_made_by_hand`), and the keep
//! takes that witness, never a bare key; account creation exempts its own key
//! through `AccountCreation` and the activation inside `pigeon-crypto`.
//!
//! What the types cannot hold, because `IntendedChange` is `pigeon-crypto`'s
//! public data and that crate cannot name the SDK's gate, is held here as a
//! closed allowlist: the name `IntendedChange` (and its module, which a glob
//! or a renaming `use` would go through) appears in one product file, and
//! there only in the function that builds the keep's exempt change and, as
//! `IntendedChange::none()`, in the observation of a received list.

use super::source::{SourceFile, body_of, code_of, functions, source_files};

/// Where the exempt change may be named: (file, function or `use`).
const NAMED_IN: &[(&str, &str)] = &[
    ("profile/own_observation.rs", "use"),
    ("profile/own_observation.rs", "intended_change"),
    ("profile/own_observation.rs", "observe_received_own_list_in"),
];

/// The tokens that name the exempt change: the type and its module.
const TOKENS: &[&str] = &["IntendedChange", "intended::"];

/// Every place of `files` that names a token: (file, function, or `use` for a
/// use declaration, or the empty string elsewhere).
fn places(files: &[SourceFile]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (path, code) in files {
        let functions = functions(code);
        for token in TOKENS {
            let mut search = 0;
            while let Some(offset) = code[search..].find(token) {
                let at = search + offset;
                search = at + token.len();
                let place = match super::source::enclosing_item(&functions, at) {
                    Some(function) => function.name.clone(),
                    None if in_use_declaration(code, at) => "use".to_owned(),
                    None => String::new(),
                };
                found.push((path.clone(), place));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Whether `offset` sits in a `use` declaration that names no alias.
fn in_use_declaration(code: &str, offset: usize) -> bool {
    let start = code[..offset].rfind(';').map_or(0, |end| end + 1);
    let end = code[offset..]
        .find(';')
        .map_or(code.len(), |end| offset + end);
    let declaration = code[start..end].trim_start_matches('}');
    let is_use = ["use ", "pub(crate) use ", "pub(super) use "]
        .iter()
        .any(|keyword| declaration.starts_with(keyword));
    is_use && !declaration.contains(" as ") && !declaration.contains("::*")
}

fn rule_violations(files: &[SourceFile]) -> Vec<String> {
    places(files)
        .into_iter()
        .filter(|(path, place)| {
            !NAMED_IN
                .iter()
                .any(|(file, allowed)| path == file && place == allowed)
        })
        .map(|(path, place)| format!("exempt change named outside the keep: {path} at {place:?}"))
        .collect()
}

#[test]
fn the_exempt_change_is_named_only_where_the_keep_builds_it() {
    assert_eq!(rule_violations(&source_files()), Vec::<String>::new());
}

#[test]
fn a_received_list_is_observed_with_no_exempt_change() {
    let files = source_files();
    let body = body_of(
        code_of(&files, "profile/own_observation.rs"),
        "observe_received_own_list_in",
    );

    assert_eq!(body.matches("IntendedChange").count(), 1);
    assert!(body.contains("&IntendedChange::none()"));
}

#[test]
fn the_offered_keep_takes_the_witness_and_not_a_bare_key() {
    let files = source_files();
    let code = code_of(&files, "profile/own_records/offered_keys.rs");
    let start = code.find("fn keep_offered_records(").unwrap();
    let signature = &code[start..start + code[start..].find('{').unwrap()];

    assert!(signature.contains("offered:&OfferedListing"), "{signature}");
    assert!(!signature.contains("DeviceAuthPublicKey"), "{signature}");
}

/// What builds or implements the witness in `files`, as a closed list:
/// `impl` blocks with the names of their functions, trait impls, struct
/// literals and the callers of its constructor.
fn witness_makers(files: &[SourceFile]) -> Vec<String> {
    let mut found = Vec::new();
    for (path, code) in files {
        let functions = functions(code);
        let mut search = 0;
        while let Some(offset) = code[search..].find("OfferedListing{") {
            let at = search + offset;
            search = at + 1;
            let before = &code[..at];
            if before.ends_with("impl ") {
                let names: Vec<String> = functions
                    .iter()
                    .filter(|function| function.start > at && function.start < impl_end(code, at))
                    .map(|function| function.name.clone())
                    .collect();
                found.push(format!("{path}: impl with {names:?}"));
            } else if !["struct ", "->", "for "]
                .iter()
                .any(|context| before.ends_with(context))
            {
                found.push(format!("{path}: struct literal"));
            }
        }
        let mut search = 0;
        while let Some(offset) = code[search..].find("for OfferedListing") {
            search = search + offset + 1;
            found.push(format!("{path}: trait impl"));
        }
        for (offset, _) in super::source::calls(code, "of_accepted_reply") {
            let caller = super::source::enclosing(&functions, offset)
                .map_or_else(String::new, |function| function.name.clone());
            found.push(format!("{path}: constructor called by {caller}"));
        }
    }
    found.sort();
    found
}

/// The index just past the `impl` block whose type name starts at `at`.
fn impl_end(code: &str, at: usize) -> usize {
    let open = at + code[at..].find('{').unwrap();
    let mut depth = 0_i32;
    for (index, character) in code[open..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return open + index + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

#[test]
fn the_witness_is_built_only_by_its_private_constructor_called_by_step_four() {
    let files = source_files();
    let code = code_of(&files, "linking/existing/step_four.rs");

    assert_eq!(
        witness_makers(&files),
        vec![
            "linking/existing/step_four.rs: constructor called by apply_reply".to_owned(),
            "linking/existing/step_four.rs: impl with [\"of_accepted_reply\", \"key\"]".to_owned(),
        ]
    );
    assert!(
        code.contains("{const fn of_accepted_reply(")
            || code.contains("}const fn of_accepted_reply(")
    );
    let struct_at = code.find("pub struct OfferedListing").unwrap();
    assert!(
        !code[..struct_at].ends_with(")]"),
        "no derive on the witness"
    );
}

#[test]
fn the_witness_rule_flags_another_maker() {
    let files = fixture(
        "relay.rs",
        "fn forge(key: K) -> OfferedListing { OfferedListing { key } }\nimpl Default for OfferedListing { fn default() -> Self { todo!() } }\nimpl OfferedListing { pub fn new(key: K) -> Self { Self { key } } }\nfn call() { OfferedListing::of_accepted_reply(k); }",
    );

    assert_eq!(
        witness_makers(&files),
        vec![
            "relay.rs: constructor called by call".to_owned(),
            "relay.rs: impl with [\"new\"]".to_owned(),
            "relay.rs: struct literal".to_owned(),
            "relay.rs: trait impl".to_owned(),
        ]
    );
}

fn fixture(path: &str, code: &str) -> Vec<SourceFile> {
    vec![(path.to_owned(), super::source::product_code(code))]
}

#[test]
fn the_rule_flags_a_call_from_another_file() {
    let files = fixture(
        "relay.rs",
        "fn relay() { let exempt = IntendedChange::none().listing(&key); }",
    );

    assert_eq!(rule_violations(&files).len(), 1);
}

#[test]
fn the_rule_flags_a_renaming_and_a_glob_use() {
    for code in [
        "use pigeon_crypto::identity_records::device_list::observation::intended::IntendedChange as Exempt;",
        "use pigeon_crypto::identity_records::device_list::observation::intended::*;",
    ] {
        let files = fixture("profile/own_observation.rs", code);

        assert_eq!(rule_violations(&files).len(), 1, "{code}");
    }
}

#[test]
fn the_rule_flags_another_function_of_the_keep_file() {
    let files = fixture(
        "profile/own_observation.rs",
        "fn observe_kept() { let exempt = IntendedChange::none(); }",
    );

    assert_eq!(rule_violations(&files).len(), 1);
}

#[test]
fn the_rule_accepts_the_allowed_places() {
    let files = fixture(
        "profile/own_observation.rs",
        "use pigeon_crypto::identity_records::device_list::observation::{anchor::OwnDeviceAnchor, intended::IntendedChange};\nfn intended_change() -> IntendedChange { IntendedChange::none() }\nfn observe_received_own_list_in() { f(&IntendedChange::none()); }",
    );

    assert_eq!(rule_violations(&files), Vec::<String>::new());
}
