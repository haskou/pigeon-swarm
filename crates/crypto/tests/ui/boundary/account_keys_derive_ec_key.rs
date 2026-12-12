// SPDX-License-Identifier: AGPL-3.0-only
// A private key returned by a function of `libsignal-account-keys`.
fn derive(backup: &libsignal_account_keys::BackupKey, aci: &libsignal_protocol::Aci) -> usize {
    let pair = backup.derive_ec_key(aci);
    std::mem::size_of_val(&pair)
}

fn main() {
    let _ = derive;
}
