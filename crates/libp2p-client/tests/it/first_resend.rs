// SPDX-License-Identifier: AGPL-3.0-only
//! The first records of an identity, signed and kept, are sent again to the real `pigeon-node` when
//! the first send was lost (ADR 0014 section 2.9.1): the node ends up with the account, and a
//! one-time prekey that it served before the resend is not served again. A node that takes no new
//! account, or no more accounts, refuses both sends by name, and the profile stays unconfirmed.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;
use pigeon_sdk::{
    FirstPublication, Profile, PublishRequest,
    error::{SdkError, TransportError},
};

use crate::support::{
    self,
    bundle_wire::BundleDirectory,
    displayed_seed::confirm_new_identity,
    faulty::{FaultPlan, Faulty, Op, Rule},
    node_process::NodeProcess,
};

const PASSWORD: &[u8] = b"first resend password";
const KEYS: usize = 3;
const DEVICE: u8 = 1;

fn request(address: &str) -> PublishRequest {
    PublishRequest {
        node_address: address.to_owned(),
        networks: vec![b"public".to_vec()],
        one_time_prekeys: KEYS,
    }
}

/// The ids of the one-time prekeys that the node serves to contacts of `account_id`, one per
/// fetch, until it has none.
async fn served_ids(address: &str, account_id: [u8; 32]) -> BTreeSet<u32> {
    let mut contact = BundleDirectory::at(address).await;
    let mut ids = BTreeSet::new();
    while let Some(key) = contact
        .fetch_bundle(account_id, DEVICE)
        .await
        .unwrap()
        .one_time_prekey
    {
        ids.insert(key.id);
    }
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_send_lost_after_signing_is_published_by_the_resend_and_a_contact_fetches_the_bundle()
 {
    let (_node, address) = NodeProcess::identities();
    let (confirmed, _) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = confirmed
        .open_profile_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &support::test_cost_environment(),
        )
        .unwrap();
    let plan = FaultPlan::new([Rule::on(Op::PublishRecord(RecordKind::IdentityDoc))
        .call(1)
        .fails(TransportError::TimedOut)]);
    let connector = Faulty::new(support::connector(), plan);

    let lost = identity
        .publish(&connector, &request(&address), &SystemClock)
        .await;

    assert!(matches!(
        lost,
        Err(SdkError::Transport(TransportError::TimedOut))
    ));
    assert!(!identity.can_sign_first_records(), "the witness is spent");
    let account_id = identity.account_id().unwrap();
    let profile = identity.into_profile_for_test();

    let published = profile
        .resend_first_publication(&connector, &address, &SystemClock)
        .await
        .unwrap();

    assert_eq!(published.one_time_prekeys_stored, 3);
    let mut contact = BundleDirectory::at(&address).await;
    let fetched = contact.fetch_bundle(account_id, DEVICE).await.unwrap();
    assert_eq!(fetched.bundle.device_id, DEVICE);
    assert!(
        fetched.one_time_prekey.is_some(),
        "the node serves a prekey of the batch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_taken_with_its_answer_lost_is_confirmed_by_the_resend_and_a_served_key_is_not_served_again()
 {
    let (_node, address) = NodeProcess::identities();
    let (confirmed, _) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = confirmed
        .open_profile_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &support::test_cost_environment(),
        )
        .unwrap();
    let account_id = identity.account_id().unwrap();
    let plan = FaultPlan::new([Rule::on(Op::PublishPrekeys).call(1).lose()]);
    let connector = Faulty::new(support::connector(), plan);

    let lost = identity
        .publish(&connector, &request(&address), &SystemClock)
        .await;

    assert!(lost.is_err(), "the answer to the batch was lost");
    // The node took the batch, so a contact is served one of its keys before the resend.
    let mut contact = BundleDirectory::at(&address).await;
    let served = contact
        .fetch_bundle(account_id, DEVICE)
        .await
        .unwrap()
        .one_time_prekey
        .expect("the node holds the batch")
        .id;
    let profile = identity.into_profile_for_test();

    profile
        .resend_first_publication(&connector, &address, &SystemClock)
        .await
        .unwrap();

    let after = served_ids(&address, account_id).await;
    assert!(
        !after.contains(&served),
        "the key that was served is not put back by the repeated batch"
    );
    assert!(after.len() < KEYS, "{after:?}");
    assert_eq!(
        profile.publication_status().unwrap().pending_at,
        None,
        "the node confirmed the batch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_closed_to_new_accounts_refuses_the_first_publication_and_the_resend_by_name() {
    // The default of `pigeon-node`: its owner takes no new account.
    let closed = NodeProcess::spawn_with(&[]);
    let address = closed.address();
    let (confirmed, _) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = confirmed
        .open_profile_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &support::test_cost_environment(),
        )
        .unwrap();
    let connector = support::connector();

    let published = identity
        .publish(&connector, &request(&address), &SystemClock)
        .await
        .err()
        .expect("the node takes no new account");
    let profile = identity.into_profile_for_test();
    let resent = profile
        .resend_first_publication(&connector, &address, &SystemClock)
        .await
        .err()
        .expect("the node still takes no new account");

    assert_eq!(published, SdkError::RegistrationClosed);
    assert_eq!(resent, SdkError::RegistrationClosed);
    assert!(
        published.to_string().ends_with(": RegistrationClosed"),
        "the text names the refusal: {published}"
    );
    drop(profile);
    let profile = Profile::open_existing_in(
        &directory.path().join("profile.db"),
        PASSWORD,
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: address
        },
        "the kept records can go to the node once it takes new accounts"
    );
}

/// A node at its `--max-identities`: the account that is there keeps its place, the next one is
/// refused by name at both sends, and its records stay kept for when a place comes free.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_at_its_account_limit_refuses_the_next_first_publication_and_the_resend_by_name() {
    let node = NodeProcess::spawn_with(&["--allow-new-identities", "--max-identities", "1"]);
    let address = node.address();
    let connector = support::connector();
    let directory = tempfile::tempdir().unwrap();
    let open = |name: &str| {
        let (confirmed, _) = confirm_new_identity();
        confirmed
            .open_profile_in(
                &directory.path().join(name),
                PASSWORD,
                &support::test_cost_environment(),
            )
            .unwrap()
    };
    let mut first = open("first.db");
    let mut next = open("next.db");
    first
        .publish(&connector, &request(&address), &SystemClock)
        .await
        .expect("the node has room for one account");

    let published = next
        .publish(&connector, &request(&address), &SystemClock)
        .await
        .err()
        .expect("the node has no room for a second account");
    let profile = next.into_profile_for_test();
    let resent = profile
        .resend_first_publication(&connector, &address, &SystemClock)
        .await
        .err()
        .expect("the node still has no room");

    assert_eq!(published, SdkError::AccountLimitReached);
    assert_eq!(resent, SdkError::AccountLimitReached);
    drop(profile);
    let profile = Profile::open_existing_in(
        &directory.path().join("next.db"),
        PASSWORD,
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: address
        },
        "the kept records can go to the node once a place comes free"
    );
}
