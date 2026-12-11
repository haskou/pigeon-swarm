// SPDX-License-Identifier: AGPL-3.0-only
// A `Protection` is made only from a wrap whose tag verified in this process;
// its fields are private and the struct is non-exhaustive, so another crate
// builds none by a struct expression.
use pigeon_crypto::local_protection::protection::{Protection, ProtectionLevel, UnlockMode};

fn literal() -> Protection {
    Protection {
        level: ProtectionLevel::Hardware,
        mode: UnlockMode::NoPassword,
    }
}

fn main() {
    let _ = literal;
}
