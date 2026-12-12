// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `base_secret_*` compile-fail cases: the locked block is
// nameable at the path they use, with the same import, so their failures come
// from the missing trait and not from an unresolved name.
use pigeon_crypto_base::secret::Secret;

fn main() {
    fn keep(secret: &Secret<[u8; 32]>) -> &Secret<[u8; 32]> {
        secret
    }
    let _ = keep;
}
