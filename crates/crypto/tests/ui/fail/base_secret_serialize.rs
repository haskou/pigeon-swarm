// SPDX-License-Identifier: AGPL-3.0-only
// The locked block of every secret type lives in `pigeon-crypto-base`; it has no
// `Serialize` there either.
use pigeon_crypto_base::secret::Secret;

fn main() {
    fn encode(secret: &Secret<[u8; 32]>) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
