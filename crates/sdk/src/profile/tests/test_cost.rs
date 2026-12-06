// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of the Argon2id wrap of the profiles that the sdk unit tests write.

use super::*;

/// The unit tests of this crate write their profiles at the test cost (ADR 0002
/// section 2.3, amendment 2026-11-10): `m` = 16 MiB, `t` = 1, `p` = 4 in the KDF
/// header of the key file, `kdf_cost_of_this_build` of the test build.
#[test]
fn sdk_unit_test_profiles_are_written_at_the_test_cost() {
    // The key file version (1), the wrap preamble (4) and `alg`, `version` (2)
    // come first; then `m`, `t` and `p`, four bytes each, little endian.
    const MEMORY_OFFSET: usize = 7;
    let directory = tempfile::tempdir().unwrap();
    existing_profile(&directory);
    let key_file = key_file_bytes(&directory);
    let field = |index: usize| {
        let start = MEMORY_OFFSET + 4 * index;
        u32::from_le_bytes(key_file[start..start + 4].try_into().unwrap())
    };

    assert_eq!(
        (field(0), field(1), field(2)),
        (16_384, 1, 4),
        "m, t and p of the KDF header"
    );
}
