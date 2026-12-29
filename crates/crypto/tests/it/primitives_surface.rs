// SPDX-License-Identifier: AGPL-3.0-only
//! The public surface of the primitive layer `pigeon-crypto-primitives` and
//! its edge into this crate (ADR 0004 section 3, ADR 0001 section 2.3).
//!
//! The primitive layer holds the seed-to-key HKDF behind one function per
//! purpose, so a second caller can only recompute the same value. Its surface
//! is read by the same inventory as this crate's (`tests/inventory`): it
//! equals `crates/crypto-primitives/public_items.txt` in both directions, the
//! parser refuses what it cannot see (`pub extern crate`, a glob or group
//! `pub use`, a `cfg` other than `cfg(test)`, a macro in item position), and
//! no public path of either crate resolves into a hash, MAC or KDF crate or,
//! for this crate, into the primitive layer, through any alias. Every public
//! function of the primitive layer takes the seed and nothing a caller could
//! choose a label, a salt rule, a cost or a length with.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use crate::public_inventory::inventory::libsignal_crates::ACCEPTED_LINES;
use crate::public_inventory::inventory::{build_inventory, check, parse_list};
use crate::public_inventory::{BASE_HIDDEN, BASE_KEYS, BASE_LIB, fixture};

const PRIMITIVES_SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../crypto-primitives/src");
const PRIMITIVES_LIST: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../crypto-primitives/public_items.txt"
);

/// One accepted parameter of a public function of the primitive layer:
/// where it may appear (`None`: in every function; a name that ends in `::`: in
/// every function of that module; otherwise the one function) and why.
struct Allowed {
    /// The type, or `name:type` where the name is part of the rule.
    shape: &'static str,
    only_in: Option<&'static [&'static str]>,
    reason: &'static str,
}

/// The closed set of parameter shapes (ADR 0001 section 2.3, ADR 0002 sections
/// 2.1 to 2.6, ADR 0008 sections 2.7 to 2.9). A shape that is not here could
/// carry a label, a salt rule, a free cost or a length, so a new one is a
/// reviewed edit of this list and of `public_items.txt`.
const ALLOWED_PARAMETERS: &[Allowed] = &[
    Allowed {
        shape: "self",
        only_in: None,
        reason: "a receiver chooses nothing",
    },
    Allowed {
        shape: "&self",
        only_in: None,
        reason: "a receiver chooses nothing",
    },
    Allowed {
        shape: "&Self",
        only_in: Some(&[
            "factor::Factor::same_as",
            "local_protection::RootKey::same_as",
        ]),
        reason: "the second value of the constant-time equality",
    },
    Allowed {
        shape: "&[u8;SEED_LEN]",
        only_in: Some(&["seed::", "local_protection::RootKey::generate_hedged"]),
        reason: "the 64 canonical seed bytes, the one input of a seed derive",
    },
    Allowed {
        shape: "&[u8;SALT_LEN]",
        only_in: Some(&["password::pw_key", "unlock::factor_only"]),
        reason: "the 16-byte per-wrap salt, a value of the header, never a rule",
    },
    Allowed {
        shape: "password:&[u8]",
        only_in: Some(&["password::pw_key"]),
        reason: "the NFKC password bytes: Argon2id has no label, and the salt is a type",
    },
    Allowed {
        shape: "Cost",
        only_in: Some(&["password::pw_key"]),
        reason: "the validated window (or the gated test tuple), never a number",
    },
    Allowed {
        shape: "u32",
        only_in: Some(&["password::Cost::product"]),
        reason: "the memory of the window, checked against floor, cap and step there",
    },
    Allowed {
        shape: "&PwKey",
        only_in: Some(&["unlock::"]),
        reason: "the password key, a value of this crate",
    },
    Allowed {
        shape: "&Factor",
        only_in: Some(&["unlock::"]),
        reason: "the factor, a value of this crate",
    },
    Allowed {
        shape: "&dyn FactorSource",
        only_in: Some(&FACTOR_DERIVES),
        reason: "the sealed keystore port, which makes the raw output",
    },
    Allowed {
        shape: "&KeyLocator",
        only_in: Some(&FACTOR_DERIVES),
        reason: "the state that finds the key; a hybrid derive binds the ciphertext in it",
    },
    Allowed {
        shape: "&[u8;PEER_POINT_LEN]",
        only_in: Some(&[
            "factor::hybrid::derive",
            "factor::hybrid::derive_for_creation",
        ]),
        reason: "the P-256 point of the kind, which the chip multiplies, never a key",
    },
    Allowed {
        shape: "body:&[u8]",
        only_in: Some(&["factor::hybrid::locator_check"]),
        reason: "the bytes of a locator before its check, which is no key, no factor and no proof",
    },
    Allowed {
        shape: "&KemSharedSecret",
        only_in: Some(&["factor::hybrid::derive_for_creation"]),
        reason: "the encapsulated secret the ML-KEM half is compared with, no input of the derive",
    },
    Allowed {
        shape: "HardwareInput<'_>",
        only_in: Some(&["factor::derive"]),
        reason: "the typed per-kind input, whose shape the kind row checks",
    },
    Allowed {
        shape: "&T1Value",
        only_in: Some(&["factor::of_t1_value"]),
        reason: "the value of the T1 kind, which the same row checks",
    },
    Allowed {
        shape: "[u8;FACTOR_LEN]",
        only_in: Some(&["factor::Factor::from_test_bytes"]),
        reason: "the bytes of a test factor, behind the `test-support` feature",
    },
    Allowed {
        shape: "header:&[u8;HEADER_LEN]",
        only_in: Some(&["seed::HistoryRoot::object_key"]),
        reason: "the 35 canonical bytes of a parsed history header, the one input of the object key",
    },
    Allowed {
        shape: "database_key:&[u8;KEY_LEN]",
        only_in: Some(&["local_protection::record_keys"]),
        reason: "the 32 bytes of the database key, the one input of the record keys",
    },
    Allowed {
        shape: "name:&str",
        only_in: Some(&[
            "local_protection::RecordKeys::tag",
            "local_protection::RecordKeys::verify",
        ]),
        reason: "the name of the record, which the tag binds behind a length prefix",
    },
    Allowed {
        shape: "sequence:u64",
        only_in: Some(&[
            "local_protection::RecordKeys::tag",
            "local_protection::RecordKeys::verify",
        ]),
        reason: "the write sequence number of the record, which the tag binds",
    },
    Allowed {
        shape: "value:&[u8]",
        only_in: Some(&[
            "local_protection::RecordKeys::tag",
            "local_protection::RecordKeys::verify",
        ]),
        reason: "the value of the record, which the tag binds whole",
    },
    Allowed {
        shape: "tag:&[u8;MAC_LEN]",
        only_in: Some(&[
            "local_protection::RecordKeys::verify",
            "local_protection::RecordKeys::add",
            "local_protection::RecordKeys::remove",
        ]),
        reason: "a tag of exactly one MAC output, which the keys check or fold into the sum",
    },
    Allowed {
        shape: "domain:HedgeDomain",
        only_in: Some(&HEDGED_DERIVES),
        reason: "the closed enum of the hedged rows of ADR 0013 section 3.3, never a label",
    },
    Allowed {
        shape: "hedge_key:&HedgeKey",
        only_in: Some(&HEDGED_DERIVES_AND_WRAP_NONCE),
        reason: "the hedge secret `S`, a value of this module with no byte exit",
    },
    Allowed {
        shape: "extra:&[u8]",
        only_in: Some(&["random::hedge::hedged", "random::hedge::derive_with"]),
        reason: "the value `X` of a row whose shape table fixes its form",
    },
    Allowed {
        shape: "extra:&[&[u8]]",
        only_in: Some(&[
            "random::hedge::hedged_pieces",
            "random::hedge::derive_pieces_with",
        ]),
        reason: "the pieces of the plaintext `X` of a row, which the module length-prefixes itself",
    },
    Allowed {
        shape: "context:&[&[u8]]",
        only_in: Some(&HEDGED_DERIVES),
        reason: "the context fields of a row, which the shape table counts and prefixes itself",
    },
    Allowed {
        shape: "out:&mut[u8]",
        only_in: Some(&HEDGED_DERIVES),
        reason: "the buffer whose length the shape table checks before `R` is drawn",
    },
    Allowed {
        shape: "context:&[u8;PROCESS_CONTEXT_LEN]",
        only_in: Some(&["local_protection::RootKey::generate_hedged"]),
        reason: "the 16 bytes of the process context of the root key row",
    },
    Allowed {
        shape: "root_key:&RootKey",
        only_in: Some(&["random::hedge::HedgeKey::derive"]),
        reason: "the root key, a value of this crate with no byte exit, the one input of the hedge key",
    },
    Allowed {
        shape: "wrap_key:&WrapKey",
        only_in: Some(&[
            "local_protection::RootKey::open",
            "local_protection::RootKey::seal",
        ]),
        reason: "the AES-256-GCM key of the key adapter that a root key is sealed under, a value of a purpose type",
    },
    Allowed {
        shape: "nonce:&[u8;NONCE_LEN]",
        only_in: Some(&[
            "local_protection::RootKey::open",
            "local_protection::RootKey::seal",
        ]),
        reason: "the nonce of one wrap, a value of its header that the hedged nonce of row 6 made",
    },
    Allowed {
        shape: "aad:&[u8]",
        only_in: Some(&[
            "local_protection::RootKey::open",
            "local_protection::RootKey::seal",
            "local_protection::RootKey::wrap_nonce",
        ]),
        reason: "the associated data of one wrap, which the tag binds (row 6 prefixes its length itself)",
    },
    Allowed {
        shape: "sealed:&[u8;SEALED_LEN]",
        only_in: Some(&["local_protection::RootKey::open"]),
        reason: "the 48 bytes of a sealed root key, authenticated before a key is returned",
    },
    Allowed {
        shape: "bytes:[u8;KEY_LEN]",
        only_in: Some(&["local_protection::RootKey::from_test_bytes"]),
        reason: "the bytes of a test root key, behind the `test-support` feature",
    },
    Allowed {
        shape: "buffer:&mut[u8]",
        only_in: Some(&["random::fill"]),
        reason: "the buffer of the one operating-system draw",
    },
    Allowed {
        shape: "block:&mut[u8;BLOCK_LEN]",
        only_in: Some(&["random::nonzero_block"]),
        reason: "the one 32-byte block that the draw refuses to leave all zero",
    },
    Allowed {
        shape: "bytes:[u8;KEY_LEN]",
        only_in: Some(&["random::hedge::HedgeKey::from_test_bytes"]),
        reason: "the bytes of a test hedge key, behind the `test-support` feature",
    },
    Allowed {
        shape: "r:[u8;R_LEN]",
        only_in: Some(&["random::hedge::with_planted_r"]),
        reason: "the `R` of a planted scope, behind the `test-support` feature",
    },
    Allowed {
        shape: "body:&mut dyn FnMut()",
        only_in: Some(&["random::hedge::with_planted_r"]),
        reason: "the body of a planted scope, behind the `test-support` feature",
    },
    Allowed {
        shape: "r:&[u8;R_LEN]",
        only_in: Some(&[
            "random::hedge::derive_with",
            "random::hedge::derive_pieces_with",
        ]),
        reason: "the `R` of a known-answer derive, behind the `test-support` feature",
    },
    Allowed {
        shape: "bytes:&[u8;KEY_LEN]",
        only_in: Some(&["node_keys::OperatorKey::from_file_bytes"]),
        reason: "the 32 bytes of the operator key file, copied in place and refused when all zero",
    },
    Allowed {
        shape: "aad:&[u8]",
        only_in: Some(&NODE_KEY_SEALS_AND_OPENS),
        reason: "the AAD of a sealed node key file, built from the slot in `pigeon-crypto`; row 38 prefixes its length itself",
    },
    Allowed {
        shape: "context:&[u8;PROCESS_CONTEXT_LEN]",
        only_in: Some(&[
            "node_keys::OperatorKey::seal_new_node_secret",
            "node_keys::OperatorKey::seal_new_identity_seed",
            "node_keys::NodeHedgeKey::challenge_nonce",
            "node_keys::NodeHedgeKey::admission_token_into",
        ]),
        reason: "the 16 bytes of the process context of rows 12, 39, 40 and 45",
    },
    Allowed {
        shape: "network_id:&[u8]",
        only_in: Some(&[
            "node_keys::OperatorKey::seal_new_node_secret",
            "node_keys::OperatorKey::seal_new_identity_seed",
        ]),
        reason: "the network id of rows 39 and 40, at most 255 bytes, its length byte written by the layer",
    },
    Allowed {
        shape: "node_secret:&NodeSecret",
        only_in: Some(&[
            "node_keys::OperatorKey::seal_new_identity_seed",
            "node_keys::NodeHedgeKey::derive",
        ]),
        reason: "the node secret of one network, a value of this layer with no byte exit, the one input of `NHK`",
    },
    Allowed {
        shape: "body:&[u8;BODY_LEN]",
        only_in: Some(&[
            "node_keys::OperatorKey::open_node_secret",
            "node_keys::OperatorKey::open_block_into",
        ]),
        reason: "the 60 bytes of nonce, ciphertext and tag of a sealed node key file",
    },
    Allowed {
        shape: "out:&mut[u8;KEY_LEN]",
        only_in: Some(&["node_keys::OperatorKey::open_block_into"]),
        reason: "the locked block of the identity seed or of the network key of `pigeon-crypto`, zeroed again on a tag failure",
    },
    Allowed {
        shape: "pnet_key:&[u8;KEY_LEN]",
        only_in: Some(&["node_keys::OperatorKey::seal_network_key_for_tests"]),
        reason: "the bytes of a test `pnet` key, behind the `test-support` feature",
    },
    Allowed {
        shape: "out:&mut[u8;KEY_LEN]",
        only_in: Some(&["node_keys::NodeHedgeKey::admission_token_into"]),
        reason: "the wiped field of the admission token of `pigeon-crypto`, filled in place (row 45)",
    },
    Allowed {
        shape: "sum:&mut[u8;MAC_LEN]",
        only_in: Some(&[
            "local_protection::RecordKeys::add",
            "local_protection::RecordKeys::remove",
        ]),
        reason: "the record-set sum that the keys add to or subtract from, never a key or an element",
    },
];

/// The derives of a factor from the raw output of a source.
const FACTOR_DERIVES: [&str; 3] = [
    "factor::derive",
    "factor::hybrid::derive",
    "factor::hybrid::derive_for_creation",
];

/// The functions that hedge a value with the hedge key (`derive_with` and
/// `derive_pieces_with` are their `test-support` twins with a given `R`).
const HEDGED_DERIVES: [&str; 4] = [
    "random::hedge::hedged",
    "random::hedge::hedged_pieces",
    "random::hedge::derive_with",
    "random::hedge::derive_pieces_with",
];

/// The seals and opens of the operator key, which take the AAD of the slot.
const NODE_KEY_SEALS_AND_OPENS: [&str; 5] = [
    "node_keys::OperatorKey::seal_new_node_secret",
    "node_keys::OperatorKey::seal_new_identity_seed",
    "node_keys::OperatorKey::open_node_secret",
    "node_keys::OperatorKey::open_block_into",
    "node_keys::OperatorKey::seal_network_key_for_tests",
];

/// The public functions of `node_keys` (ADR 0031 sections 5.1 and 5.2, ADR
/// 0013 rows 11, 12, 37 to 40 and 45), whole: the operator key is built from
/// the file bytes only, a generated node secret or seed leaves only sealed, a
/// node secret only by its open, the node hedge key hedges the two values of
/// the node (rows 12 and 45) and hands out nothing, and no function returns a
/// key, a hedge key or the bytes of one. The exceptions are behind the
/// `test-support` feature, last in the list: the pair of byte readers of the key
/// canary (`canary_bytes` of `pigeon-crypto`) and the sealer of a `pnet` key.
const NODE_KEY_FUNCTIONS: [&str; 11] = [
    "fn node_keys::NodeHedgeKey::admission_token_into(&self,context:&[u8;PROCESS_CONTEXT_LEN],out:&mut[u8;KEY_LEN])",
    "fn node_keys::NodeHedgeKey::challenge_nonce(&self,context:&[u8;PROCESS_CONTEXT_LEN])->[u8;KEY_LEN]",
    "fn node_keys::NodeHedgeKey::derive(node_secret:&NodeSecret)->Self",
    "fn node_keys::OperatorKey::from_file_bytes(bytes:&[u8;KEY_LEN])->Result<Self,AllZeroKey>",
    "fn node_keys::OperatorKey::open_block_into(&self,aad:&[u8],body:&[u8;BODY_LEN],out:&mut[u8;KEY_LEN])->Result<(),OpenError>",
    "fn node_keys::OperatorKey::open_node_secret(&self,aad:&[u8],body:&[u8;BODY_LEN])->Result<NodeSecret,OpenError>",
    "fn node_keys::OperatorKey::seal_new_identity_seed(&self,node_secret:&NodeSecret,aad:&[u8],context:&[u8;PROCESS_CONTEXT_LEN],network_id:&[u8])->Result<[u8;BODY_LEN],ShapeError>",
    "fn node_keys::OperatorKey::seal_new_node_secret(&self,aad:&[u8],context:&[u8;PROCESS_CONTEXT_LEN],network_id:&[u8])->Result<[u8;BODY_LEN],ShapeError>",
    "test-support fn node_keys::NodeHedgeKey::test_bytes(&self)->&[u8;KEY_LEN]",
    "test-support fn node_keys::NodeSecret::test_bytes(&self)->&[u8;KEY_LEN]",
    "test-support fn node_keys::OperatorKey::seal_network_key_for_tests(&self,aad:&[u8],pnet_key:&[u8;KEY_LEN])->Result<[u8;BODY_LEN],ShapeError>",
];

/// The function lines of `node_keys` in `lines` that are not the agreed ones
/// (a `test-support` line included: the node keys have no test door but the
/// two readers of the key canary and the sealer of a `pnet` key).
fn unagreed_node_key_functions<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .filter(|line| function_path(line).is_some_and(|path| path.starts_with("node_keys::")))
        .filter(|line| !NODE_KEY_FUNCTIONS.contains(line))
        .collect()
}

/// [`HEDGED_DERIVES`] and the nonce of a root-key wrap, which hedges with the
/// hedge key too.
const HEDGED_DERIVES_AND_WRAP_NONCE: [&str; 5] = [
    "random::hedge::hedged",
    "random::hedge::hedged_pieces",
    "random::hedge::derive_with",
    "random::hedge::derive_pieces_with",
    "local_protection::RootKey::wrap_nonce",
];

/// `line` without the `test-support ` prefix of a gated item.
fn ungated(line: &str) -> &str {
    line.strip_prefix("test-support ").unwrap_or(line)
}

/// The function path of the inventory line `line` (`fn path(name:type,..)->..`).
fn function_path(line: &str) -> Option<&str> {
    let rest = ungated(line)
        .strip_prefix("fn ")
        .or_else(|| ungated(line).strip_prefix("const fn "))?;
    Some(&rest[..rest.find('(')?])
}

/// Whether the shape `allowed` is accepted in the function `path`.
fn is_accepted_in(allowed: &Allowed, path: &str) -> bool {
    allowed.only_in.is_none_or(|places| {
        places.iter().any(|place| {
            if place.ends_with("::") {
                path.starts_with(place)
            } else {
                path == *place
            }
        })
    })
}

/// The parameters of the inventory line `line` (`fn path(name:type,..)->..`)
/// whose type is not accepted in that function, and a generic function as a
/// whole: a slice, a string, an integer or a type parameter could carry a
/// label, a salt rule, a cost or a length. A line that is not a function has
/// none.
fn refused_parameters(line: &str, allowed: &[Allowed]) -> Vec<String> {
    let Some(path) = function_path(line) else {
        return Vec::new();
    };
    let rest = ungated(line)
        .strip_prefix("fn ")
        .or_else(|| ungated(line).strip_prefix("const fn "))
        .expect("a function line");
    let open = path.len();
    if rest[..open].contains('<') || line.contains(" in impl") {
        return vec![format!("generic function: {line}")];
    }
    let mut depth = 0_usize;
    let mut parameters = Vec::new();
    let mut current = String::new();
    for character in rest[open + 1..].chars() {
        match character {
            '(' | '[' | '<' => depth += 1,
            ')' if depth == 0 => break,
            ')' | ']' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parameters.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    if !current.is_empty() {
        parameters.push(current);
    }
    parameters
        .into_iter()
        .filter(|parameter| {
            let shape = parameter
                .split_once(':')
                .map_or(parameter.as_str(), |(_, ty)| ty);
            !allowed.iter().any(|entry| {
                (entry.shape == shape || entry.shape == parameter) && is_accepted_in(entry, path)
            })
        })
        .map(|parameter| format!("{parameter} in {line}"))
        .collect()
}

#[test]
fn the_primitive_layer_surface_equals_its_checked_in_list() {
    let list = fs::read_to_string(PRIMITIVES_LIST)
        .expect("crates/crypto-primitives/public_items.txt is checked in");
    if let Err(report) = check(Path::new(PRIMITIVES_SRC), &list) {
        let computed = build_inventory(Path::new(PRIMITIVES_SRC)).unwrap_or_default();
        panic!("{report}\nCOMPUTED LIST:\n{}\n", computed.join("\n"));
    }
}

#[test]
fn no_public_function_of_the_primitive_layer_takes_a_label_a_salt_rule_a_free_cost_or_a_length() {
    let list = fs::read_to_string(PRIMITIVES_LIST)
        .expect("crates/crypto-primitives/public_items.txt is checked in");
    let lines = parse_list(&list).expect("the list parses");
    let functions = lines
        .iter()
        .filter(|line| function_path(line).is_some())
        .count();
    assert!(
        functions >= 10,
        "the list has {functions} functions: {lines:#?}"
    );
    let refused: Vec<String> = lines
        .iter()
        .flat_map(|line| refused_parameters(line, ALLOWED_PARAMETERS))
        .collect();
    assert!(
        refused.is_empty(),
        "refused parameters:\n{}",
        refused.join("\n")
    );
    for entry in ALLOWED_PARAMETERS {
        assert!(!entry.reason.is_empty(), "{}", entry.shape);
        let used = lines.iter().any(|line| {
            function_path(line).is_some_and(|path| {
                is_accepted_in(entry, path)
                    && ["(", ",", ":"]
                        .iter()
                        .any(|before| line.contains(&format!("{before}{}", entry.shape)))
            })
        });
        assert!(
            used,
            "the shape {} is allowed but no function takes it",
            entry.shape
        );
    }
}

#[test]
fn the_parameter_rule_refuses_every_chosen_input() {
    for line in [
        "fn seed::expand_label(seed:&[u8;SEED_LEN],label:&[u8])->Result<HistoryRoot,DeriveError>",
        "fn seed::derive(info:&'static[u8])->IdentityKeySeed",
        "fn seed::derive(label:&str)->IdentityKeySeed",
        "fn seed::derive(label:Vec<u8>)->IdentityKeySeed",
        "fn seed::derive(label:impl AsRef<[u8]>)->IdentityKeySeed",
        "fn seed::derive(salt:Option<&[u8]>)->IdentityKeySeed",
        "fn seed::derive(seed:&[u8])->IdentityKeySeed",
        "fn seed::derive(seed:&[u8;32])->IdentityKeySeed",
        "fn seed::derive(seed:&[u8;64])->IdentityKeySeed",
        "fn seed::derive(cost:u32)->IdentityKeySeed",
        "fn seed::derive(length:usize)->IdentityKeySeed",
        "fn seed::derive(seed:&[u8;SEED_LEN],purpose:Purpose)->IdentityKeySeed",
        "fn seed::derive<L:AsRef<[u8]>>(label:L)->IdentityKeySeed",
        "fn seed::Labelled<L>::derive(&self)->IdentityKeySeed in impl<L>",
        "const fn seed::derive(label:&'static[u8])->IdentityKeySeed",
        "fn seed::HistoryRoot::with_label(self,label:&[u8])->HistoryRoot",
        "fn password::pw_key(password:&[u8],salt:&[u8;SALT_LEN],memory_kib:u32)->Result<PwKey,PasswordKeyError>",
        "fn password::pw_key(password:&[u8],salt:&[u8],cost:Cost)->Result<PwKey,PasswordKeyError>",
        "fn password::pw_key(password:&[u8],salt:&[u8;SALT_LEN],cost:Cost,label:&[u8])->Result<PwKey,PasswordKeyError>",
        "fn password::Cost::new(memory_kib:u32,passes:u32)->Cost",
        "const fn password::Cost::with_passes(self,passes:u32)->Cost",
        "fn password::pw_key_for(password:&[u8],salt:&[u8;SALT_LEN],cost:Cost)->PwKey",
        "fn unlock::password_with_label(pw_key:&PwKey,label:&[u8])->Result<WrapKey,UnlockError>",
        "fn unlock::password_only(pw_key:&PwKey,salt:&[u8;SALT_LEN])->Result<WrapKey,UnlockError>",
        "fn unlock::derive(ikm:&[u8;64])->Result<WrapKey,UnlockError>",
        "fn unlock::password_only<R>(pw_key:&PwKey,rng:R)->Result<WrapKey,UnlockError>",
        "fn unlock::password_only(pw_key:&PwKey,length:usize)->Result<WrapKey,UnlockError>",
        "fn factor::derive_raw(raw:&[u8])->Result<Factor,FactorFailure>",
        "fn factor::derive(raw:&[u8;32])->Result<Factor,FactorFailure>",
        "fn factor::derive(source:&dyn FactorSource,locator:&KeyLocator,input:HardwareInput<'_>,label:&[u8])->Result<Factor,FactorFailure>",
        "fn factor::of_t1_value(value:&T1Value,length:usize)->Result<Factor,FactorFailure>",
        "fn unlock::factor_only(factor:&Factor,salt:&[u8])->Result<WrapKey,UnlockError>",
        "fn seed::HistoryRoot::object_key(&self,info:&[u8])->Result<ObjectKey,DeriveError>",
        "fn seed::HistoryRoot::object_key(&self,header:&[u8])->Result<ObjectKey,DeriveError>",
        "fn seed::HistoryRoot::object_key(&self,label:&[u8],header:&[u8;HEADER_LEN])->Result<ObjectKey,DeriveError>",
        "fn seed::HistoryRoot::object_key_from_prk(prk:&[u8;KEY_LEN],header:&[u8;HEADER_LEN])->Result<ObjectKey,DeriveError>",
        "fn seed::object_key(root:&[u8;KEY_LEN],header:&[u8;HEADER_LEN])->Result<ObjectKey,DeriveError>",
        "fn local_protection::record_keys(label:&[u8],database_key:&[u8;KEY_LEN])->Result<RecordKeys,RecordError>",
        "fn local_protection::record_keys(database_key:&[u8])->Result<RecordKeys,RecordError>",
        "fn local_protection::record_keys(key:&[u8;KEY_LEN])->Result<RecordKeys,RecordError>",
        "fn local_protection::record_keys(database_key:&[u8;KEY_LEN],length:usize)->Result<RecordKeys,RecordError>",
        "fn local_protection::RecordKeys::element(&self,tag:&[u8;MAC_LEN])->Result<[u8;MAC_LEN],RecordError>",
        "fn local_protection::RecordKeys::tag(&self,name:&str,sequence:u64,value:&[u8],label:&[u8])->Result<[u8;MAC_LEN],RecordError>",
        "fn local_protection::RecordKeys::tag(&self,name:&str,sequence:u64,tag:&[u8;MAC_LEN])->Result<[u8;MAC_LEN],RecordError>",
        "fn local_protection::RecordKeys::add(&self,sum:&mut[u8;MAC_LEN],element:&[u8;MAC_LEN])->Result<(),RecordError>",
        "fn local_protection::RecordKeys::remove(&self,sum:&[u8;MAC_LEN],tag:&[u8;MAC_LEN])->Result<(),RecordError>",
        "fn local_protection::RecordKeys::mac(&self,message:&[u8])->Result<[u8;MAC_LEN],RecordError>",
        "fn random::hedge::hedged(domain:&[u8],hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged(domain:&str,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged(r:&[u8;R_LEN],domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged(domain:HedgeDomain,hedge_key:&[u8;KEY_LEN],extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged(domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],length:usize)->Result<(),ShapeError>",
        "fn random::hedge::hedged_with<R:RngCore>(rng:&mutR,domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged_pieces(domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::HedgeKey::derive(label:&[u8],root_key:&[u8;KEY_LEN])->Result<HedgeKey,HedgeError>",
        "fn random::hedge::HedgeKey::derive(root_key:&[u8;KEY_LEN])->Result<HedgeKey,HedgeError>",
        "fn local_protection::RootKey::seal(&self,wrap_key:&[u8;KEY_LEN],nonce:&[u8;NONCE_LEN],aad:&[u8])->Result<[u8;SEALED_LEN],RootKeyError>",
        "fn local_protection::RootKey::generate(seed:&[u8;SEED_LEN])->Self",
        "fn random::fill(buffer:&mut[u8],length:usize)",
        "fn random::fill_with(rng:&mutdynRngCore,buffer:&mut[u8])",
        "fn random::nonzero_block(block:&mut[u8])",
        "fn random::hedge::derive(r:&[u8;R_LEN],domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
    ] {
        assert!(
            !refused_parameters(line, ALLOWED_PARAMETERS).is_empty(),
            "passed: {line}"
        );
    }
}

#[test]
fn the_parameter_rule_passes_the_purpose_inputs() {
    for line in [
        "fn seed::identity_key(seed:&[u8;SEED_LEN])->Result<IdentityKeySeed,DeriveError>",
        "fn seed::history_root_v1(seed:&[u8;SEED_LEN])->Result<HistoryRoot,DeriveError>",
        "fn seed::IdentityKeySeed::into_secret(self)->Secret<[u8;KEY_LEN]>",
        "fn seed::DeriveError::fmt(&self)->String",
        "fn password::pw_key(password:&[u8],salt:&[u8;SALT_LEN],cost:Cost)->Result<PwKey,PasswordKeyError>",
        "const fn password::Cost::product(memory_kib:u32)->Result<Self,CostError>",
        "fn password::known_answer()->Option<[u8;32]>",
        "fn unlock::password_and_factor(pw_key:&PwKey,factor:&Factor)->Result<WrapKey,UnlockError>",
        "fn unlock::factor_only(factor:&Factor,salt:&[u8;SALT_LEN])->Result<WrapKey,UnlockError>",
        "fn unlock::password_only(pw_key:&PwKey)->Result<WrapKey,UnlockError>",
        "fn factor::derive(source:&dyn FactorSource,locator:&KeyLocator,input:HardwareInput<'_>)->Result<Factor,FactorFailure>",
        "fn factor::of_t1_value(value:&T1Value)->Result<Factor,FactorFailure>",
        "fn factor::Factor::same_as(&self,other:&Self)->bool",
        "fn seed::HistoryRoot::object_key(&self,header:&[u8;HEADER_LEN])->Result<ObjectKey,DeriveError>",
        "fn local_protection::record_keys(database_key:&[u8;KEY_LEN])->Result<RecordKeys,RecordError>",
        "fn local_protection::RecordKeys::tag(&self,name:&str,sequence:u64,value:&[u8])->Result<[u8;MAC_LEN],RecordError>",
        "fn local_protection::RecordKeys::verify(&self,name:&str,sequence:u64,value:&[u8],tag:&[u8;MAC_LEN])->Result<(),RecordError>",
        "fn local_protection::RecordKeys::add(&self,sum:&mut[u8;MAC_LEN],tag:&[u8;MAC_LEN])->Result<(),RecordError>",
        "fn local_protection::RecordKeys::remove(&self,sum:&mut[u8;MAC_LEN],tag:&[u8;MAC_LEN])->Result<(),RecordError>",
        "fn random::hedge::hedged(domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[u8],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn random::hedge::hedged_pieces(domain:HedgeDomain,hedge_key:&HedgeKey,extra:&[&[u8]],context:&[&[u8]],out:&mut[u8])->Result<(),ShapeError>",
        "fn local_protection::RootKey::generate_hedged(seed:&[u8;SEED_LEN],context:&[u8;PROCESS_CONTEXT_LEN])->Self",
        "fn local_protection::RootKey::open(wrap_key:&WrapKey,nonce:&[u8;NONCE_LEN],aad:&[u8],sealed:&[u8;SEALED_LEN])->Result<Self,RootKeyError>",
        "fn local_protection::RootKey::seal(&self,wrap_key:&WrapKey,nonce:&[u8;NONCE_LEN],aad:&[u8])->Result<[u8;SEALED_LEN],RootKeyError>",
        "fn local_protection::RootKey::wrap_nonce(&self,hedge_key:&HedgeKey,aad:&[u8])->Result<[u8;NONCE_LEN],ShapeError>",
        "fn local_protection::RootKey::same_as(&self,other:&Self)->bool",
        "fn random::hedge::HedgeKey::derive(root_key:&RootKey)->Result<HedgeKey,HedgeError>",
        "fn random::fill(buffer:&mut[u8])",
        "fn random::nonzero_block(block:&mut[u8;BLOCK_LEN])",
        "fn random::check_generator()",
        "struct seed::IdentityKeySeed",
        "impl ZeroizeOnDrop for seed::HistoryRoot",
    ] {
        assert_eq!(
            refused_parameters(line, ALLOWED_PARAMETERS),
            Vec::<String>::new(),
            "{line}"
        );
    }
}

/// The lines of the inventory of the fixture with `keys_tail` planted in `keys`.
fn planted_lines(keys_tail: &str) -> Result<Vec<String>, String> {
    let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    build_inventory(&dir.path().join("src"))
}

/// An item behind the `test-support` feature (in either accepted spelling,
/// itself, through its module or through its impl) is listed with the
/// `test-support` prefix, and one without the gate is not: the list states
/// which public items a product build lacks.
#[test]
fn an_item_behind_the_test_support_gate_is_listed_with_its_gate() {
    let gate = "#[cfg(feature = \"test-support\")]";
    let widened = "#[cfg(any(test, feature = \"test-support\"))]";
    let cases = [
        (
            format!("{gate}\npub fn f() {{}}"),
            vec!["test-support fn keys::f()"],
        ),
        (
            format!("{widened}\npub fn f() {{}}"),
            vec!["test-support fn keys::f()"],
        ),
        (
            format!("{gate}\n#[must_use]\npub const fn f() -> u8 {{ 1 }}"),
            vec!["test-support const fn keys::f()->u8"],
        ),
        (
            format!("{gate}\nimpl Seed {{ pub fn f(&self) {{}} }}"),
            vec!["test-support fn keys::Seed::f(&self)"],
        ),
        (
            format!("{gate}\npub mod inner {{ pub fn f() {{}} }}"),
            vec![
                "test-support mod keys::inner",
                "test-support fn keys::inner::f()",
            ],
        ),
        (
            format!(
                "{gate}\n#[derive(Clone)]\npub struct Handle;\n{gate}\nimpl Drop for Handle {{ fn drop(&mut self) {{}} }}"
            ),
            vec![
                "test-support struct keys::Handle",
                "test-support derive Clone for keys::Handle",
                "test-support impl Drop for keys::Handle",
            ],
        ),
        ("pub fn f() {}".to_owned(), vec!["fn keys::f()"]),
    ];
    for (planted, expected) in cases {
        let lines = planted_lines(&planted).expect("a gated item parses");
        for line in expected {
            assert!(
                lines.iter().any(|l| l == line),
                "{planted}: no {line} in {lines:#?}"
            );
        }
        let prefixed = lines
            .iter()
            .filter(|l| l.starts_with("test-support "))
            .count();
        assert_eq!(
            prefixed == 0,
            !planted.contains("test-support"),
            "{planted}: only the gated lines carry the prefix: {lines:#?}"
        );
    }
}

/// Dropping a gate, or moving it to another item, changes the list: the item
/// that lost its gate and the item that gained one are both reported.
#[test]
fn a_dropped_or_moved_test_support_gate_changes_the_list() {
    let gate = "#[cfg(feature = \"test-support\")]";
    let list = |keys_tail: &str| {
        let lines = planted_lines(keys_tail).expect("parses");
        format!("# fixture list\n{}\n", lines.join("\n"))
    };
    let listed = list(&format!(
        "{gate}\npub fn takes_r() {{}}\npub fn other() {{}}"
    ));
    for (label, tail) in [
        (
            "dropped",
            "pub fn takes_r() {}\npub fn other() {}".to_owned(),
        ),
        (
            "moved",
            format!("pub fn takes_r() {{}}\n{gate}\npub fn other() {{}}"),
        ),
    ] {
        let keys = format!("{BASE_KEYS}\n{tail}\n");
        let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
        let error = check(&dir.path().join("src"), &listed).expect_err(label);
        assert!(
            error.contains("NEW in the source") && error.contains("STALE in the list"),
            "{label}: {error}"
        );
        assert!(
            error.contains("test-support fn keys::takes_r()"),
            "{label}: {error}"
        );
    }
    check(
        &fixture(
            BASE_LIB,
            &format!("{BASE_KEYS}\n{gate}\npub fn takes_r() {{}}\npub fn other() {{}}\n"),
            BASE_HIDDEN,
        )
        .path()
        .join("src"),
        &listed,
    )
    .expect("the same source passes");
}

/// Any other `cfg` over the feature is a surface the list cannot state: the
/// inventory refuses it.
#[test]
fn every_other_cfg_over_the_feature_is_refused_by_the_inventory() {
    for planted in [
        "#[cfg(feature = \"other\")]\npub fn f() {}",
        "#[cfg(not(feature = \"test-support\"))]\npub fn f() {}",
        "#[cfg(all(test, feature = \"test-support\"))]\npub fn f() {}",
        "#[cfg_attr(feature = \"test-support\", derive(Clone))]\npub struct S;",
    ] {
        let error = planted_lines(planted).expect_err(planted);
        assert!(error.contains("unsupported"), "{planted}: {error}");
    }
}

/// Asserts that the inventory refuses the planted `keys_tail` and names `needle`.
fn assert_refused(keys_tail: &str, needle: &str) {
    let keys = format!("{BASE_KEYS}\n{keys_tail}\n");
    let dir = fixture(BASE_LIB, &keys, BASE_HIDDEN);
    let error = build_inventory(&dir.path().join("src"))
        .expect_err("a public path into a refused crate must fail the inventory");
    assert!(
        error.contains(needle),
        "{keys_tail}\nexpected {needle:?} in:\n{error}"
    );
}

/// A public item of this crate that hands out a value of the primitive layer
/// would give every dependent its methods (`into_secret` among them) without
/// an edge to it: refused through every route a path can take.
#[test]
fn a_public_path_of_this_crate_into_the_primitive_layer_is_refused() {
    for keys_tail in [
        "pub fn seed() -> pigeon_crypto_primitives::seed::IdentityKeySeed { loop {} }",
        "use pigeon_crypto_primitives::seed::IdentityKeySeed;\npub fn seed() -> IdentityKeySeed { loop {} }",
        "use pigeon_crypto_primitives::seed as s;\npub fn seed() -> Option<s::HistoryRoot> { None }",
        "use pigeon_crypto_primitives as p;\npub struct Holder(pub p::seed::IdentityPqSeed);",
        "type Root = pigeon_crypto_primitives::seed::HistoryRoot;\npub fn seed() -> Root { loop {} }",
        "pub use pigeon_crypto_primitives::seed::IdentityKeySeed;",
        "use pigeon_crypto_primitives as p;\npub use p::seed;",
        "impl From<pigeon_crypto_primitives::seed::HistoryRoot> for Seed { fn from(_: pigeon_crypto_primitives::seed::HistoryRoot) -> Self { loop {} } }",
        "pub fn pw_key() -> pigeon_crypto_primitives::password::PwKey { loop {} }",
        "use pigeon_crypto_primitives::password::PwKey;\npub fn pw_key() -> Result<PwKey, ()> { loop {} }",
        "use pigeon_crypto_primitives::factor::Factor as Raw;\npub struct Holder(pub Raw);",
        "pub use pigeon_crypto_primitives::unlock::password_only;",
    ] {
        assert_refused(keys_tail, "pigeon_crypto_primitives");
    }
}

/// No public path of either crate resolves into a hash, MAC or KDF crate: a
/// raw re-export or a raw return type would hand out the primitive with a
/// chosen key or label.
#[test]
fn a_public_path_into_a_hash_mac_or_kdf_crate_is_refused() {
    for (keys_tail, needle) in [
        ("pub use hkdf::Hkdf;", "hkdf"),
        ("use hkdf as h;\npub use h::Hkdf;", "hkdf"),
        (
            "pub fn raw() -> hkdf::Hkdf<sha2::Sha256> { loop {} }",
            "hkdf",
        ),
        (
            "use hmac::Hmac;\npub fn raw() -> Hmac<sha2::Sha256> { loop {} }",
            "hmac",
        ),
        (
            "type Raw = sha2::Sha256;\npub fn raw() -> Raw { loop {} }",
            "sha2",
        ),
        (
            "pub struct Holder(pub digest::Output<sha2::Sha256>);",
            "digest",
        ),
        ("impl digest::KeyInit for Seed { }", "digest"),
        ("pub use argon2::Params;", "argon2"),
        (
            "pub fn raw() -> argon2::Argon2<'static> { loop {} }",
            "argon2",
        ),
        (
            "use argon2 as a;\npub struct Holder(pub a::Block);",
            "argon2",
        ),
        ("pub use password_hash::PasswordHash;", "password_hash"),
        (
            "type Raw = password_hash::SaltString;\npub fn raw() -> Raw { loop {} }",
            "password_hash",
        ),
        ("pub use blake2::Blake2b512;", "blake2"),
        (
            "use hmac::{Hmac, Mac};\npub fn mac() -> Hmac<sha2::Sha256> { loop {} }",
            "hmac",
        ),
        (
            "pub fn mac() -> hmac::digest::CtOutput<hmac::Hmac<sha2::Sha256>> { loop {} }",
            "hmac",
        ),
        (
            "pub fn expander() -> Result<hkdf::Hkdf<sha2::Sha256>, ()> { loop {} }",
            "hkdf",
        ),
        (
            "pub struct RecordKeys { pub set: hmac::Hmac<sha2::Sha256> }",
            "hmac",
        ),
        ("pub use hmac::Mac;", "hmac"),
        ("pub use hkdf::HkdfExtract;", "hkdf"),
        ("pub use rand09;", "rand09"),
        ("pub use rand09::rngs::OsRng;", "rand09"),
        (
            "use rand09 as r;\npub fn rng() -> r::rngs::OsRng { loop {} }",
            "rand09",
        ),
        ("pub use rand_core::RngCore;", "rand_core"),
        ("pub use getrandom::SysRng;", "getrandom"),
        (
            "pub fn hedged_with<R: rand09::RngCore>(rng: &mut R) {}",
            "rand09",
        ),
        (
            "pub struct Other;\nimpl rand09::RngCore for Other { }",
            "rand09",
        ),
        (
            "use rand09::RngCore;\npub struct Other;\nimpl RngCore for Other { }",
            "rand09",
        ),
    ] {
        assert_refused(keys_tail, needle);
    }
}

/// The two generator impls of the aborting draw path are the only public
/// lines that may name a generator crate; the same impl on any other type is
/// refused by `a_public_path_into_a_hash_mac_or_kdf_crate_is_refused`.
#[test]
fn the_accepted_generator_impls_are_exactly_the_two_of_the_aborting_draw_path() {
    assert_eq!(
        ACCEPTED_LINES,
        [
            "impl CryptoRng for random::AbortingRng",
            "impl RngCore for random::AbortingRng",
        ]
    );
    let list = fs::read_to_string(PRIMITIVES_LIST).unwrap();
    for line in ACCEPTED_LINES {
        assert!(list.lines().any(|listed| listed == line), "{line}");
    }
}

/// ADR 0031 sections 5.1 and 5.2: the node key functions of the primitive
/// layer are exactly the agreed ones, each listed once.
#[test]
fn the_node_key_functions_of_the_primitive_layer_are_the_agreed_ones() {
    let list = fs::read_to_string(PRIMITIVES_LIST)
        .expect("crates/crypto-primitives/public_items.txt is checked in");
    let lines = parse_list(&list).expect("the list parses");
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut listed: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| function_path(line).is_some_and(|path| path.starts_with("node_keys::")))
        .collect();
    listed.sort_unstable();
    assert_eq!(listed, NODE_KEY_FUNCTIONS, "the node key functions");
    assert_eq!(unagreed_node_key_functions(&lines), Vec::<&str>::new());
}

/// The control of the rule above: a byte exit, a handed-out AES key or hedge
/// key, an unsealed producer and a test door are each refused.
#[test]
fn the_node_key_rule_refuses_a_key_exit_and_an_unsealed_producer() {
    for line in [
        "fn node_keys::OperatorKey::aead_key(&self)->WrapKey",
        "fn node_keys::OperatorKey::expose(&self)->&[u8;KEY_LEN]",
        "fn node_keys::OperatorKey::hedge_key(&self)->HedgeKey",
        "fn node_keys::NodeSecret::generate()->Self",
        "fn node_keys::OperatorKey::draw_node_secret(&self,context:&[u8;PROCESS_CONTEXT_LEN],network_id:&[u8])->NodeSecret",
        "fn node_keys::NodeSecret::expose(&self)->&[u8;KEY_LEN]",
        "fn node_keys::OperatorKey::open_identity_seed(&self,aad:&[u8],body:&[u8;BODY_LEN])->Result<[u8;KEY_LEN],OpenError>",
        "test-support fn node_keys::OperatorKey::test_bytes(&self)->&[u8;KEY_LEN]",
    ] {
        assert_eq!(
            unagreed_node_key_functions(&[line]),
            vec![line],
            "passed: {line}"
        );
    }
    for line in NODE_KEY_FUNCTIONS {
        assert!(unagreed_node_key_functions(&[line]).is_empty(), "{line}");
    }
}
