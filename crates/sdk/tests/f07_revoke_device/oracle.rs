// SPDX-License-Identifier: AGPL-3.0-only
//! The keys a seed derives, from the independent oracle of the e2e harness
//! (`e2e/harness/derive_oracle.py`, PS-171): the expected bytes of the canary
//! scan never come from a product accessor, so a wrong product derivation
//! cannot be planted and searched while the real bytes leak. The seed goes to
//! the oracle on its standard input only; the four answers come back as
//! hexadecimal lines and are kept as bytes in `Zeroizing` storage.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    io::Write as _,
    process::{Command, Stdio},
};

use zeroize::Zeroizing;

/// The path of the oracle, from the repository root.
const ORACLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../e2e/harness/derive_oracle.py"
);

/// The four values the oracle derives from one seed.
pub struct Derived {
    /// The identity HKDF output.
    pub identity_okm: Zeroizing<Vec<u8>>,
    /// The identity private key as libsignal serializes it (clamped).
    pub identity_clamped: Zeroizing<Vec<u8>>,
    /// The history root key.
    pub history_key: Zeroizing<Vec<u8>>,
    /// The ML-DSA-87 key seed.
    pub ml_dsa_87_seed: Zeroizing<Vec<u8>>,
}

fn unhex(line: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        (0..line.len() / 2)
            .map(|index| u8::from_str_radix(&line[2 * index..2 * index + 2], 16).unwrap())
            .collect(),
    )
}

/// What the oracle derives from `seed` (the 64 canonical characters).
pub fn derive(seed: &str) -> Derived {
    let mut child = Command::new("python3")
        .args(["-I", ORACLE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot run python3 for the derivation oracle");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(seed.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let stdout = Zeroizing::new(output.stdout);
    assert!(
        output.status.success(),
        "the derivation oracle refused the seed"
    );
    let text = Zeroizing::new(String::from_utf8(stdout.to_vec()).unwrap());
    let mut lines = text.lines();
    let mut next = || unhex(lines.next().expect("four lines from the oracle"));
    Derived {
        identity_okm: next(),
        identity_clamped: next(),
        history_key: next(),
        ml_dsa_87_seed: next(),
    }
}
