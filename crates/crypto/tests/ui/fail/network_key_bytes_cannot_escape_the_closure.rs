// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::node_keys::NetworkKey;

// The 32 bytes borrow the locked block only for the call; `R` cannot borrow it.
fn keep(network_key: NetworkKey) {
    let _ = network_key.with_pnet_key_bytes(|bytes| bytes);
}

fn main() {
    let _ = keep;
}
