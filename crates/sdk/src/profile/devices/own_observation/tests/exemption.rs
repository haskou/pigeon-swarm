// SPDX-License-Identifier: AGPL-3.0-only
//! The exempt change of ADR 0027 section 2.3 is reachable only from the gated
//! operations. The types hold it:
//!
//! - `IntendedChange` is private to `pigeon-crypto` (trybuild
//!   `intended_change_built_outside_the_crate`). An exemption exists only inside
//!   the `IntendedDeviceList` that `RecordSigner::device_list_with_intent`
//!   returns (trybuild `intended_device_list_built_by_hand`); that signer is
//!   banned in the clippy files of `sdk` and `core`, so each call is a reviewed
//!   signing site. The keep observes the very list its carrier holds, and the
//!   received path takes none (`observe_received_takes_no_exemption`).
//! - The A9 listing is kept only with the `OfferedListing` witness (trybuild
//!   `offered_listing_made_by_hand`), and `check_intended_change` checks the
//!   signer's record. `ObservedTransition::observe_kept` is banned, with one
//!   reviewed `#[expect]` in `Profile::observe_kept`. Here: the keeps'
//!   signatures, pinned by coercion.

use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::observation::intended::{IntendedDeviceList, KeptDeviceList},
};

use super::source::{SourceFile, code_of, functions, source_files};
use crate::{error::SdkError, linking::OfferedListing, profile::Profile};

/// The gated keeps take the signed carrier by value, never bare bytes, and
/// give back the kept list that is published; the A9 keep takes the witness,
/// never a bare key: the compiler holds both signatures.
#[test]
fn the_gated_keeps_take_the_signed_carrier_and_the_offered_keep_takes_the_witness() {
    type OfferedKeep =
        fn(&Profile, &AccountId, &[u8], IntendedDeviceList, &OfferedListing) -> KeepResult;
    type JoinedKeep = fn(&Profile, &AccountId, &[u8], IntendedDeviceList) -> KeepResult;
    type KeepResult = Result<KeptDeviceList, SdkError>;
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
