// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;

fn main() {
    // The linking temporary id keeps the classical-only formula, so it never
    // converts into an `AccountId` and is never taken where one is expected.
    fn convert(temporary: LinkingTemporaryId) -> AccountId {
        temporary.into()
    }
    fn account_bytes(account: &AccountId) -> &[u8; 32] {
        account.as_bytes()
    }
    fn pass(temporary: &LinkingTemporaryId) -> &[u8; 32] {
        account_bytes(temporary)
    }
    let _ = (convert, pass);
}
