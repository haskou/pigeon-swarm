// SPDX-License-Identifier: AGPL-3.0-only
//! The first list of a recovery (ADR 0025 section 2.8.4, the recovery paragraph, point 1): the new
//! device signs the version above the list the recovery fetched, and the mark of an unconfirmed
//! list is cleared once the node serves that list back. Real keys, records and profile; only the
//! transport is a double.

use pigeon_core::own_list::VerifiedOwnList;

use super::{
    leftover::{list_with, other_key, own_key, recovery_profile},
    *,
};
use crate::{
    directory::DirectoryClient,
    recovery::listing::{ListingContext, publish_listing},
    scripted::MemoryDirectory,
};

#[tokio::test]
async fn a_list_the_node_serves_back_is_confirmed_at_the_version_above_the_fetched_one() {
    let directory = tempfile::tempdir().unwrap();
    let (_path, profile) = recovery_profile(&directory);
    let seed = crate::test_support::seed::from_provisioning(SEED.as_bytes()).unwrap();
    let account = Account::for_device(
        seed,
        profile.crypto_device_id(),
        profile.signer().registration_id(),
    );
    let account_id = account.account_id().unwrap();
    let (identity_doc, _) = records(SEED, 1, &[1]);
    let fetched = list_with(4, &[(1, other_key())]);
    let keys = account.keys().unwrap();
    let first = VerifiedOwnList::verify(fetched, keys).unwrap();
    let mut node = DirectoryClient::new(MemoryDirectory::default());

    let version = publish_listing(
        &mut node,
        &ListingContext {
            account: &account,
            account_id: &account_id,
            keys,
            device_key: own_key(&profile),
            profile: &profile,
            identity_doc_bytes: &identity_doc,
        },
        TypedSeedProof::for_test(&account),
        &first,
    )
    .await
    .unwrap();

    assert_eq!(version, 5);
    assert!(!profile.listing_unconfirmed().unwrap());
}
