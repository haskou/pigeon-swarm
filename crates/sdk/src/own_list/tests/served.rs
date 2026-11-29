// SPDX-License-Identifier: AGPL-3.0-only
//! What a node may serve after a refusal (cases 18 to 20): a list of another
//! account or one that is not canonical teaches nothing and signs nothing,
//! and a witness spent for another device publishes nothing.

use std::time::SystemTime;

use pigeon_core::account::Account;
use pigeon_crypto::{
    error::RecordError, identity_records::device_list::DeviceSet, registration_id::RegistrationId,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::identity_records::RecordEncodingError;

use super::{
    Bench, MULTI_ROUND, OPS, OwnListOperation, fetch_served, new_key, publish_own_device_list,
};
use crate::{
    linking::{Publish, test_support::Existing},
    own_list::OwnListError,
    profile::UserAuthorization,
    recovery::TypedSeedProof,
};

const OTHER_SEED: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

#[tokio::test]
async fn a_valid_list_of_another_account_served_after_a_refusal_signs_nothing_on_every_operation() {
    let clock = ManualClock::at(SystemTime::now());
    let other = Existing::with_seed(OTHER_SEED, &clock);
    let mut devices = DeviceSet::new();
    devices
        .add(
            other.account.device_id(),
            other.device_key.public_key().unwrap(),
        )
        .unwrap();
    let foreign = other.signed_list(5, &devices);
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        bench.node.script(&[Publish::Stale(5)]);
        bench.node.serve_when_stale(vec![foreign.clone()]);

        let result = bench.run(op).await;

        assert!(
            matches!(
                result,
                Err(OwnListError::ServedInvalid(RecordError::WrongAccount))
            ),
            "{op:?}: a list of another account is not believed: {:?}",
            result.as_ref().err()
        );
        assert_eq!(bench.node.published().len() - before, 1, "{op:?}");
    }
}

#[tokio::test]
async fn a_non_canonical_served_list_teaches_nothing_and_signs_nothing() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        let hidden = new_key();
        let mut damaged = bench.sibling(5, &[hidden]);
        damaged.push(0);
        let kept = bench.kept_version();
        bench.node.script(&[Publish::Stale(5)]);
        bench.node.serve_when_stale(vec![damaged]);

        let result = bench.run(op).await;

        assert!(
            matches!(
                result,
                Err(OwnListError::ServedInvalid(RecordError::Encoding(
                    RecordEncodingError::NotCanonical
                )))
            ),
            "{op:?}: {:?}",
            result.as_ref().err()
        );
        assert_eq!(bench.node.published().len() - before, 1, "{op:?}");
        let learned = bench
            .scene
            .pending()
            .iter()
            .any(|stored| stored.notice().key().is_some_and(|(_, key)| key == hidden));
        assert!(!learned, "{op:?}: the damaged list raised no notice");
        assert_eq!(
            bench.kept_version(),
            kept + 1,
            "{op:?}: only the list this publication signed was kept"
        );
    }
}

#[tokio::test]
async fn a_publication_with_a_spent_authorization_of_another_device_signs_nothing() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    let stranger = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();
    let spent = UserAuthorization::for_test(&stranger)
        .spend_for(&stranger)
        .unwrap();
    let before = bench.node.requests().len();

    let subject = bench.fixture.subject();
    let device = publish_own_device_list(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::DeviceRevocation(spent, second),
    )
    .await;

    assert!(matches!(device, Err(OwnListError::WrongWitness)));
    let spent = UserAuthorization::for_test(&stranger)
        .spend_for(&stranger)
        .unwrap();
    let own = publish_own_device_list(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::OwnKeyRevocation(spent),
    )
    .await;
    assert!(matches!(own, Err(OwnListError::WrongWitness)));
    let proof = TypedSeedProof::for_test(stranger.account_id().unwrap());
    let recovery = publish_own_device_list(
        &mut bench.directory,
        &bench.scene.profile,
        &subject,
        OwnListOperation::RecoveryFinish(proof),
    )
    .await;
    assert!(matches!(recovery, Err(OwnListError::WrongWitness)));
    assert_eq!(bench.node.requests().len(), before, "no request was sent");
}

/// The fetch of a publication (`own_list/fetch.rs`) goes through X1 of
/// `ServedDeviceList`: a served own list that lists a key this device never
/// saw raises its notice before the list is verified (ADR 0027 section 2.2).
#[tokio::test]
async fn an_own_list_fetch_with_a_key_never_seen_raises_its_notice() {
    let mut bench = Bench::new();
    let hidden = new_key();
    bench.node.serve(bench.sibling(2, &[hidden]));
    let subject = bench.fixture.subject();

    let fetched = fetch_served(&mut bench.directory, &bench.scene.profile, &subject).await;

    assert_eq!(fetched.unwrap().version(), 2);
    let raised = bench
        .scene
        .pending()
        .iter()
        .any(|stored| stored.notice().key().is_some_and(|(_, key)| key == hidden));
    assert!(raised, "the key never seen raised its notice");
}
