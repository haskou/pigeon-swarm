// SPDX-License-Identifier: AGPL-3.0-only
//! PS-659 (PS-650 review SL-PS650R1, finding F3): opening a profile raises the
//! stored Argon2id memory cost on the product path (ADR 0002 section 2.5).
//!
//! An integration test is built against the product variant of `pigeon-sdk`
//! (no `cfg(test)` in the library), so `Profile::open_or_create` runs here with
//! the real memory reading and the real suspend-counting clock, exactly as a
//! client does. The unit tests of the crate cannot reach that wiring: their
//! `Environment::for_open` reads unknown memory on purpose (PS-650), so a
//! product probe that always answered "unknown" survived the whole suite.
//!
//! Everything is real: the profile is created and opened through the public
//! API, Argon2id runs at its production cost, and the wrap is read back from
//! the key file on disk. No crypto is replaced by a double.
//!
//! A profile is created at the floor of 256 MiB (ADR 0002 section 2.1), and the
//! header reader refuses anything below it (section 2.3, `MemoryBelowFloor`),
//! so there is no stored value under the floor to plant: the raise that this
//! test proves goes from the floor to a larger 64 MiB step.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use pigeon_platform::memory::{MemoryProbe, SystemMemoryProbe};
use pigeon_sdk::Profile;

const PASSWORD: &[u8] = b"sdk raise on open test password";
/// A canonical provisioning seed: 64 characters of `[0-9a-z]` (spec section 3.2).
const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

const KIB_PER_MIB: u32 = 1024;
/// The memory cost a new profile is written with: 256 MiB (ADR 0002 section 2.1).
const FLOOR_KIB: u32 = 256 * KIB_PER_MIB;
/// The raise moves in steps of 64 MiB (ADR 0002 section 2.3).
const STEP_KIB: u32 = 64 * KIB_PER_MIB;
/// The reader's cap: 1 GiB (ADR 0002 section 2.3).
const CAP_KIB: u32 = 1024 * KIB_PER_MIB;

const BYTES_PER_MIB: u64 = 1024 * 1024;
/// A raised `m` never passes total RAM divided by 8 (ADR 0002 section 2.5 step 3).
const TOTAL_RAM_DIVISOR: u64 = 8;
/// Free RAM needed beyond twice the raised matrix: 1 GiB (ADR 0002 section 2.5 step 3).
const FREE_RAM_HEADROOM_BYTES: u64 = 1024 * BYTES_PER_MIB;

/// Opens that may raise before the test gives up. The raise is one attempt per
/// open, and the time budget of step 3 reads the clock around the Argon2 call,
/// so a machine that is busy for one derivation can still raise at the next.
const OPENS_BEFORE_GIVING_UP: usize = 3;

/// The bytes of the key file that sit before `m`: the key file version (1),
/// then the wrapped root key up to its KDF header (version, mode, kind, flags:
/// 4), then `alg` and `version` of the header (2). The layout is in
/// `local_protection/format.rs` of `pigeon-crypto`.
const MEMORY_OFFSET: usize = 1 + 4 + 2;
/// The mode byte of a password-only wrap, at offset 2 of the key file.
const MODE_PASSWORD_ONLY: u8 = 0x03;
/// `alg` 1 (Argon2id over the NFKC password) and `version` 0x13 of the KDF
/// header (ADR 0002 section 2.3), at offsets 5 and 6 of the key file.
const KDF_ALGORITHM: u8 = 1;
const ARGON2_VERSION: u8 = 0x13;

/// The Argon2id memory cost, in KiB, that the key file of the profile at
/// `database_path` stores in its KDF header.
fn stored_memory_kib(database_path: &Path) -> u32 {
    let mut key_file_name = database_path.file_name().unwrap().to_owned();
    key_file_name.push(".rootkey");
    let bytes = std::fs::read(database_path.with_file_name(key_file_name)).unwrap();
    assert_eq!(bytes[2], MODE_PASSWORD_ONLY, "not a password-only wrap");
    assert_eq!(bytes[5], KDF_ALGORITHM, "not an Argon2id header");
    assert_eq!(bytes[6], ARGON2_VERSION, "not Argon2 version 0x13");
    let memory: [u8; 4] = bytes[MEMORY_OFFSET..MEMORY_OFFSET + 4].try_into().unwrap();
    u32::from_le_bytes(memory)
}

/// Fails, with the reason, when this machine could never let an unlock take the
/// first step above the floor, so a host that is too small shows up as such and
/// not as a broken raise. The reading is the real one of the product.
fn assert_the_machine_allows_a_raise() {
    let first_step_bytes = u64::from(FLOOR_KIB + STEP_KIB) * 1024;
    let reading = SystemMemoryProbe
        .read()
        .expect("this target reports no memory, so no raise is ever tried: run on Linux");
    assert!(
        reading.total / TOTAL_RAM_DIVISOR >= first_step_bytes,
        "host too small to raise: total RAM {} MiB / 8 is below the first step of {} MiB",
        reading.total / BYTES_PER_MIB,
        first_step_bytes / BYTES_PER_MIB,
    );
    assert!(
        reading.available >= 2 * first_step_bytes + FREE_RAM_HEADROOM_BYTES,
        "host too busy to raise: {} MiB available, the first step needs {} MiB",
        reading.available / BYTES_PER_MIB,
        (2 * first_step_bytes + FREE_RAM_HEADROOM_BYTES) / BYTES_PER_MIB,
    );
}

/// ADR 0002 section 2.5 and review SL-PS650R1 F3: the product `open` stores a
/// raised wrap, so the next start unlocks with the larger cost.
#[test]
fn opening_a_profile_on_the_product_path_raises_the_stored_argon2id_memory_cost() {
    let directory = tempfile::tempdir().unwrap();
    let database_path = directory.path().join("profile.db");
    assert_the_machine_allows_a_raise();

    drop(Profile::open_or_create(&database_path, PASSWORD, SEED).unwrap());
    assert_eq!(
        stored_memory_kib(&database_path),
        FLOOR_KIB,
        "a new profile is written at the floor"
    );

    let mut raised_to = FLOOR_KIB;
    for _ in 0..OPENS_BEFORE_GIVING_UP {
        drop(Profile::open_or_create(&database_path, PASSWORD, SEED).unwrap());
        raised_to = stored_memory_kib(&database_path);
        if raised_to > FLOOR_KIB {
            break;
        }
    }

    assert!(
        raised_to > FLOOR_KIB,
        "{OPENS_BEFORE_GIVING_UP} opens left the stored memory cost at the floor: the product \
         open does not raise it (ADR 0002 section 2.5)"
    );
    assert!(
        raised_to <= CAP_KIB && raised_to.is_multiple_of(STEP_KIB),
        "the raised cost of {raised_to} KiB is outside the 64 MiB steps up to 1 GiB"
    );
    // The next start unlocks with the raised wrap and keeps the profile.
    drop(Profile::open_or_create(&database_path, PASSWORD, SEED).unwrap());
    assert!(stored_memory_kib(&database_path) >= raised_to);
}
