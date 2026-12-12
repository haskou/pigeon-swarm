// SPDX-License-Identifier: AGPL-3.0-only
// The locked block of every secret type lives in `pigeon-crypto-base`; it has no
// `Display` there either.
use pigeon_crypto_base::secret::Secret;

fn main() {
    fn print(secret: &Secret<[u8; 32]>) -> String {
        format!("{secret}")
    }
    let _ = print;
}
