// SPDX-License-Identifier: AGPL-3.0-only
//! The exempt change of ADR 0027 section 2.3 is reachable only from the gated
//! operations (card C2; review SL-PS804 M3; card PS-829). The types hold it:
//!
//! - `IntendedChange` is private to `pigeon-crypto` (trybuild
//!   `intended_change_built_outside_the_crate` in that crate): no SDK code can
//!   name, build or widen one. An exemption exists only inside the
//!   `IntendedDeviceList` that `RecordSigner::device_list_with_intent` returns
//!   with the list it signs (trybuild `intended_device_list_built_by_hand`),
//!   and that signer is banned in `crates/sdk/clippy.toml` and
//!   `crates/core/clippy.toml` like `RecordSigner::device_list` (PS-401), so
//!   each call is a reviewed signing site. The keep observes the very list the
//!   carrier holds (`ObservedTransition::observe_kept`), so an exemption cannot
//!   move to another list, and the received path takes none (trybuild
//!   `observe_received_takes_no_exemption`).
//! - The A9 listing is kept only with the `OfferedListing` witness that step
//!   four alone makes (trybuild `offered_listing_made_by_hand`), never a bare
//!   key, and the keep checks that the signer recorded that key and only
//!   offered keys as revoked (`check_intended_change`). Only that check may
//!   apply a carrier: `ObservedTransition::observe_kept` is banned in
//!   `crates/sdk/clippy.toml`, with one reviewed `#[expect]` in
//!   `Profile::observe_kept` (review SL-PS829 finding 1).
//!
//! The closed allowlist of PS-804 over the name `IntendedChange` is gone: the
//! compiler now refuses every place it listed as forbidden. What stays here is
//! the keeps' signatures, pinned by coercion, and the one maker of the witness,
//! which a private constructor inside this crate cannot show on its own.

use pigeon_crypto::{
    account::AccountId, identity_records::device_list::observation::intended::IntendedDeviceList,
};

use super::source::{SourceFile, code_of, functions, source_files};
use crate::{error::SdkError, linking::OfferedListing, profile::Profile};

/// The gated keeps take the signed carrier, never bare bytes, and the A9 keep
/// takes the witness, never a bare key: the compiler holds both signatures
/// (review SL-PS829 finding 2).
#[test]
fn the_gated_keeps_take_the_signed_carrier_and_the_offered_keep_takes_the_witness() {
    type OfferedKeep =
        fn(&Profile, &AccountId, &[u8], &IntendedDeviceList, &OfferedListing) -> KeepResult;
    type JoinedKeep = fn(&Profile, &AccountId, &[u8], &IntendedDeviceList) -> KeepResult;
    type KeepResult = Result<(), SdkError>;
    let _: OfferedKeep = Profile::keep_offered_records;
    let _: JoinedKeep = Profile::keep_joined_records;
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
    let code = code_of(&files, "linking/existing_side/existing/step_four.rs");

    assert_eq!(
        witness_makers(&files),
        vec![
            "linking/existing_side/existing/step_four.rs: constructor called by apply_reply".to_owned(),
            "linking/existing_side/existing/step_four.rs: impl with [\"of_accepted_reply\", \"key\"]".to_owned(),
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
