// SPDX-License-Identifier: AGPL-3.0-only
//! The one copy of the sealed identity file and the floor proof of the fixture
//! identity `A`: the unit tests of the node start from it
//! (`identity::test_node_identity`), and the process tests include this file
//! from `tests/integration/fixtures/node_identities.rs`. It depends on nothing
//! but `std`, because that fixture is included by other crates.

/// `identity.public.v1` of `A` under the test operator key `[0x5a; 32]`, in hex.
pub const IDENTITY_HEX: &str = "0101001666fcaab1c5e8eb8d0868449bebbc7431e8295cce80c2d50f58afdea163c74b0648fffbdff65c51be82ff8a3174ed4c4c611dd7727238736a9bad65";

/// The least floor nonce of the key of `A` as a proof, in hex.
pub const FLOOR_PROOF_HEX: &str = "01000000000007d94c";
