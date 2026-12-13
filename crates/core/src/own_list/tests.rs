// SPDX-License-Identifier: AGPL-3.0-only
//! The own-list signer with real signatures: the join only verified lists can
//! build, and the one signer that applies a change to it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    dual_signature::dual_sign,
    identity_records::{
        RecordSigner,
        device_list::{DeviceStatus, observation::intended::IntendedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};
use pigeon_proto::identity_records::{
    DeviceList, IdentityRecordFields, RecordExtras, RecordSignature, Signed,
};

use super::*;
use crate::registration::{FIRST_VERSION, first_records_for_tests, network_ids};

/// Test accounts A and B of the shared mothers of `pigeon-crypto`.
const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// An account of one seed, with its keys as a receiver has them.
struct Scene {
    account: Account,
    keys: AccountKeys,
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn scene_of(seed: &[u8; 64], device_id: u8) -> Scene {
    let account = Account::for_device(
        crate::test_seed::from_provisioning(seed).unwrap(),
        id(device_id),
        RegistrationId::generate(),
    );
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = signer
        .identity_doc(
            FIRST_VERSION,
            network_ids(&[b"public".to_vec()]).unwrap(),
            None,
        )
        .unwrap();
    let account_id = account.account_id().unwrap();
    let keys = VerifiedIdentityDoc::verify(&bytes, &account_id, None, None)
        .unwrap()
        .keys()
        .clone();
    Scene { account, keys }
}

fn scene(device_id: u8) -> Scene {
    scene_of(SEED, device_id)
}

impl Scene {
    fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The first list of the account, listing `own` under the id of the
    /// account, as registration signs it.
    fn first_list(&self, own: &DeviceAuthKey) -> VerifiedOwnList {
        let records = first_records_for_tests(
            &self.account,
            own,
            network_ids(&[b"public".to_vec()]).unwrap(),
            &TestClock,
        )
        .unwrap();
        VerifiedOwnList::verify(records.device_list, &self.keys).unwrap()
    }

    fn join(&self, lists: &[&VerifiedOwnList]) -> VerifiedJoin {
        VerifiedJoin::of(&self.account_id(), lists).unwrap()
    }

    /// The list a signer produced, verified as a receiver does.
    fn verified(&self, signed: &SignedOwnList) -> VerifiedOwnList {
        VerifiedOwnList::verify(signed.intended().bytes().to_vec(), &self.keys).unwrap()
    }

    fn sign(
        &self,
        lists: &[&VerifiedOwnList],
        offered: &[DeviceAuthPublicKey],
        change: OwnListChange,
    ) -> Result<SignedOwnList, CoreError> {
        let unit = listing_unit_for_tests(&self.account)?;
        sign_own_list(&self.account, &self.join(lists), offered, change, unit)
    }

    /// A chain of lists: the first, then one `Rejoin` per extra version.
    fn chain(&self, own: &DeviceAuthKey, versions: u64) -> Vec<VerifiedOwnList> {
        let mut lists = vec![self.first_list(own)];
        for _ in FIRST_VERSION..versions {
            let last = lists.last().unwrap();
            let signed = self.sign(&[last], &[], OwnListChange::Rejoin).unwrap();
            lists.push(self.verified(&signed));
        }
        lists
    }
}

fn own_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().unwrap()
}

fn intended_revocations(list: &IntendedDeviceList) -> Vec<DeviceAuthPublicKey> {
    list.intended_revocations()
}

#[test]
fn a_join_of_no_list_is_refused() {
    let scene = scene(1);
    assert!(matches!(
        VerifiedJoin::of(&scene.account_id(), &[]),
        Err(CoreError::Record(RecordError::InvalidJoinState))
    ));
}

#[test]
fn a_join_of_two_accounts_is_refused() {
    let (mine, other) = (scene(1), scene_of(OTHER_SEED, 1));
    let (mine_list, other_list) = (mine.first_list(&own_key()), other.first_list(&own_key()));
    assert!(matches!(
        VerifiedJoin::of(&mine.account_id(), &[&mine_list, &other_list]),
        Err(CoreError::Record(RecordError::WrongAccount))
    ));
    assert!(matches!(
        VerifiedJoin::of(&other.account_id(), &[&mine_list]),
        Err(CoreError::Record(RecordError::WrongAccount))
    ));
}

#[test]
fn the_signer_refuses_a_join_of_another_account_before_it_signs() {
    let (mine, other) = (scene(1), scene_of(OTHER_SEED, 1));
    let other_list = other.first_list(&own_key());
    let join = other.join(&[&other_list]);
    let unit = listing_unit_for_tests(&mine.account).unwrap();
    let result = sign_own_list(&mine.account, &join, &[], OwnListChange::Rejoin, unit);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::WrongAccount))
    ));
}

#[test]
fn sign_own_list_refuses_a_unit_of_another_account_before_signing() {
    let (mine, other) = (scene(1), scene_of(OTHER_SEED, 1));
    let list = mine.first_list(&own_key());
    let join = mine.join(&[&list]);
    let strangers_unit = listing_unit_for_tests(&other.account).unwrap();
    let refused = sign_own_list(
        &mine.account,
        &join,
        &[],
        OwnListChange::Rejoin,
        strangers_unit,
    );
    assert!(matches!(
        refused,
        Err(CoreError::Record(RecordError::WrongAccount))
    ));
    let own_unit = listing_unit_for_tests(&mine.account).unwrap();
    let signed = sign_own_list(&mine.account, &join, &[], OwnListChange::Rejoin, own_unit).unwrap();
    assert_eq!(signed.intended().version(), FIRST_VERSION + 1);
}

#[test]
fn the_join_floor_is_the_highest_version_in_any_order() {
    let scene = scene(1);
    let chain = scene.chain(&own_key(), 3);
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let lists: Vec<&VerifiedOwnList> = order.iter().map(|index| &chain[*index]).collect();
        assert_eq!(scene.join(&lists).version_floor(), 3, "{order:?}");
    }
}

/// `fields` signed by both keys of `account` over its own signed message, as
/// the bytes of a record: the writer API of the product cannot sign a chosen
/// floor, `added_at`, extras, or two lists of one version, and the tests that
/// need one of them sign the fields themselves.
pub(super) fn sign_fields(account: &Account, fields: DeviceList) -> Vec<u8> {
    let message = fields.signed_message().unwrap();
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signature = dual_sign(
        &identity,
        &identity_pq,
        DeviceList::DOMAIN,
        &message[DeviceList::DOMAIN.len()..],
    )
    .unwrap();
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .unwrap()
}

/// `list` signed again by the account at `version` with the unknown
/// capability `capability`: a list a newer device of the account published.
fn with_capability(
    scene: &Scene,
    list: &VerifiedOwnList,
    version: u64,
    capability: u32,
) -> VerifiedOwnList {
    let mut fields = Signed::<DeviceList>::decode(list.bytes()).unwrap().fields;
    fields.version = version;
    fields.extras = RecordExtras::new(vec![capability], Vec::new()).unwrap();
    VerifiedOwnList::verify(sign_fields(&scene.account, fields), &scene.keys).unwrap()
}

/// Spec §3.10.3, writer carry-forward: the signer reads the extras from the
/// lists of the join, so no caller can drop them.
#[test]
fn the_signer_carries_the_extras_of_the_highest_list_of_the_join() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let lower = with_capability(&scene, &first, 1, 9);
    let higher = with_capability(&scene, &first, 2, 4);
    for lists in [[&lower, &higher], [&higher, &lower]] {
        let signed = scene.sign(&lists, &[], OwnListChange::Rejoin).unwrap();
        assert_eq!(scene.verified(&signed).list().extras().capabilities(), [4]);
    }
    let plain = scene.sign(&[&first], &[], OwnListChange::Rejoin).unwrap();
    assert_eq!(
        scene.verified(&plain).list().extras(),
        &RecordExtras::empty()
    );
}

#[test]
fn the_signer_signs_one_above_the_floor_and_refuses_u64_max() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let signed = scene.sign(&[&first], &[], OwnListChange::Rejoin).unwrap();
    assert_eq!(signed.intended().version(), FIRST_VERSION + 1);
    assert_eq!(scene.verified(&signed).list().version(), FIRST_VERSION + 1);

    let mut exhausted = scene.join(&[&first]);
    exhausted.version_floor = u64::MAX;
    let unit = listing_unit_for_tests(&scene.account).unwrap();
    let result = sign_own_list(&scene.account, &exhausted, &[], OwnListChange::Rejoin, unit);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::VersionExhausted))
    ));
}

#[test]
fn the_signer_keeps_every_tombstone_of_the_join() {
    let scene = scene(1);
    let own = own_key();
    let first = scene.first_list(&own);
    let (linked, revoked) = (key(), key());
    let with_linked = scene
        .sign(&[&first], &[], OwnListChange::ListLinked(linked))
        .unwrap();
    let with_linked = scene.verified(&with_linked);
    let with_revoked = scene
        .sign(&[&with_linked], &[], OwnListChange::RevokeChosen(linked))
        .unwrap();
    let with_revoked = scene.verified(&with_revoked);
    let again = scene
        .sign(&[&with_revoked], &[], OwnListChange::Rejoin)
        .unwrap();
    let devices = scene.verified(&again).list().devices().clone();
    assert!(matches!(
        devices.status(&linked),
        Some(DeviceStatus::Revoked(_))
    ));
    assert!(devices.status(&revoked).is_none());
    assert_eq!(
        devices.status(&own.public_key().unwrap()),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn revoking_a_key_outside_the_join_signs_nothing() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    for change in [
        OwnListChange::RevokeChosen(key()),
        OwnListChange::RemoveThisDevice(key()),
        OwnListChange::RevokeOwn(key()),
    ] {
        let result = scene.sign(&[&first], &[], change);
        assert!(matches!(
            result,
            Err(CoreError::Record(RecordError::UnknownDevice))
        ));
    }
}

#[test]
fn an_offered_key_outside_the_join_signs_nothing() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let result = scene.sign(&[&first], &[key()], OwnListChange::Rejoin);
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::UnknownDevice))
    ));
}

#[test]
fn listing_linked_takes_the_lowest_free_id_and_refuses_a_known_key() {
    let scene = scene(1);
    let own = own_key();
    let first = scene.first_list(&own);
    let new_key = key();
    let signed = scene
        .sign(&[&first], &[], OwnListChange::ListLinked(new_key))
        .unwrap();
    assert_eq!(signed.device_id(), Some(id(2)));
    assert_eq!(signed.intended().intended_listing(), Some(new_key));
    let verified = scene.verified(&signed);
    assert_eq!(
        verified.list().devices().status(&new_key),
        Some(DeviceStatus::Active(id(2)))
    );

    let revoking = scene
        .sign(&[&verified], &[], OwnListChange::RevokeChosen(new_key))
        .unwrap();
    let revoked = scene.verified(&revoking);
    let known = scene.sign(&[&revoked], &[], OwnListChange::ListLinked(new_key));
    assert!(matches!(
        known,
        Err(CoreError::Record(RecordError::DeviceKeyKnown))
    ));
}

/// Two fresh keys, the larger first.
fn two_keys_larger_first() -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let (one, other) = (key(), key());
    if one.serialize() > other.serialize() {
        (one, other)
    } else {
        (other, one)
    }
}

/// Two lists that give the id `id` to `first` and to `second`, each signed
/// from `base` alone: the join of both has the two keys sharing the id, the
/// larger one active and the smaller one on standby.
fn lists_sharing_an_id(
    scene: &Scene,
    base: &VerifiedOwnList,
    change: fn(DeviceAuthPublicKey) -> OwnListChange,
    keys: (DeviceAuthPublicKey, DeviceAuthPublicKey),
) -> (VerifiedOwnList, VerifiedOwnList) {
    let (larger, smaller) = keys;
    let with_larger = scene.sign(&[base], &[], change(larger)).unwrap();
    let with_smaller = scene.sign(&[base], &[], change(smaller)).unwrap();
    (scene.verified(&with_larger), scene.verified(&with_smaller))
}

fn assert_key_known(result: &Result<SignedOwnList, CoreError>, what: &str) {
    assert!(
        matches!(result, Err(CoreError::Record(RecordError::DeviceKeyKnown))),
        "{what}"
    );
}

#[test]
fn listing_linked_refuses_an_active_and_a_standby_key() {
    let scene = scene(1);
    let own = own_key();
    let first = scene.first_list(&own);
    let keys = two_keys_larger_first();
    let (larger, smaller) = keys;
    let (with_larger, with_smaller) =
        lists_sharing_an_id(&scene, &first, OwnListChange::ListLinked, keys);

    let active = scene.sign(&[&with_larger], &[], OwnListChange::ListLinked(larger));
    assert_key_known(&active, "a key that is active in the join");
    let standby = scene.sign(
        &[&with_larger, &with_smaller],
        &[],
        OwnListChange::ListLinked(smaller),
    );
    assert_key_known(&standby, "a key on standby in the join");
    let own = scene.sign(
        &[&first],
        &[],
        OwnListChange::ListLinked(own.public_key().unwrap()),
    );
    assert_key_known(&own, "a key the first list holds");
}

#[test]
fn listing_recovering_refuses_an_active_and_a_standby_key() {
    let first = self::scene(1).first_list(&own_key());
    let scene = scene(2);
    let keys = two_keys_larger_first();
    let (larger, smaller) = keys;
    let (with_larger, with_smaller) =
        lists_sharing_an_id(&scene, &first, OwnListChange::ListRecovering, keys);

    let active = scene.sign(
        &[&first, &with_larger],
        &[],
        OwnListChange::ListRecovering(larger),
    );
    assert_key_known(&active, "a key that is active in the join");
    let standby = scene.sign(
        &[&first, &with_larger, &with_smaller],
        &[],
        OwnListChange::ListRecovering(smaller),
    );
    assert_key_known(&standby, "a key on standby in the join");
}

#[test]
fn listed_again_keeps_the_id_and_signs_above_the_floor() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let listed = key();
    let kept = scene
        .sign(&[&first], &[], OwnListChange::ListLinked(listed))
        .unwrap();
    let kept = scene.verified(&kept);
    let again = OwnListChange::ListedAgain {
        key: listed,
        device_id: id(2),
    };

    for lists in [vec![&kept], vec![&first, &kept]] {
        let signed = scene.sign(&lists, &[], again).unwrap();

        assert_eq!(signed.device_id(), Some(id(2)));
        assert_eq!(signed.version(), kept.version() + 1);
        assert_eq!(signed.intended().intended_listing(), Some(listed));
        assert_eq!(
            scene.verified(&signed).devices().status(&listed),
            Some(DeviceStatus::Active(id(2)))
        );
    }
}

#[test]
fn listed_again_refuses_an_absent_a_revoked_a_standby_and_a_foreign_id_key() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let listed = key();
    let kept = scene
        .sign(&[&first], &[], OwnListChange::ListLinked(listed))
        .unwrap();
    let kept = scene.verified(&kept);
    let again = |key, device_id| OwnListChange::ListedAgain { key, device_id };

    let absent = scene.sign(&[&first], &[], again(key(), id(2)));
    assert!(matches!(
        absent,
        Err(CoreError::Record(RecordError::UnknownDevice))
    ));
    let revoked = scene
        .sign(&[&kept], &[], OwnListChange::RevokeChosen(listed))
        .unwrap();
    let revoked = scene.verified(&revoked);
    assert_key_known(
        &scene.sign(&[&revoked], &[], again(listed, id(2))),
        "a revoked key",
    );
    assert_key_known(
        &scene.sign(&[&kept], &[], again(listed, id(3))),
        "a key listed under another id",
    );
    assert_key_known(
        &scene.sign(&[&kept], &[listed], again(listed, id(2))),
        "a key the failure rule revokes in the same list",
    );
}

#[test]
fn listed_again_refuses_a_sibling_on_the_id_in_both_key_orders() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let keys = two_keys_larger_first();
    let (larger, smaller) = keys;
    let (with_larger, with_smaller) =
        lists_sharing_an_id(&scene, &first, OwnListChange::ListLinked, keys);
    let again = |key| OwnListChange::ListedAgain {
        key,
        device_id: id(2),
    };

    let shadowing = scene.sign(&[&with_larger, &with_smaller], &[], again(larger));
    assert!(
        matches!(
            shadowing,
            Err(CoreError::Record(RecordError::DeviceIdTaken(2)))
        ),
        "the listed key is the larger one: the sibling is on standby beside it"
    );
    let shadowed = scene.sign(&[&with_larger, &with_smaller], &[], again(smaller));
    assert_key_known(
        &shadowed,
        "the listed key is the smaller one: it is on standby",
    );
}

#[test]
fn listing_recovering_lists_the_key_under_the_id_of_the_account() {
    // The first list was signed by device 1 of the same seed.
    let first = self::scene(1).first_list(&own_key());
    let scene = scene(2);
    let recovering = key();
    let signed = scene
        .sign(&[&first], &[], OwnListChange::ListRecovering(recovering))
        .unwrap();
    assert_eq!(signed.device_id(), Some(id(2)));
    assert_eq!(signed.intended().intended_listing(), Some(recovering));
    assert_eq!(
        scene.verified(&signed).list().devices().status(&recovering),
        Some(DeviceStatus::Active(id(2)))
    );
}

#[test]
fn listing_recovering_refuses_a_taken_id() {
    // The first list holds device 2 as the account's own id.
    let scene = scene(2);
    let first = scene.first_list(&own_key());
    let result = scene.sign(&[&first], &[], OwnListChange::ListRecovering(key()));
    assert!(matches!(
        result,
        Err(CoreError::Record(RecordError::DeviceIdTaken(2)))
    ));
}

#[test]
fn rejoin_intends_only_the_offered_tombstones() {
    let scene = scene(1);
    let first = scene.first_list(&own_key());
    let (offered, other) = (key(), key());
    let first = {
        let signed = scene
            .sign(&[&first], &[], OwnListChange::ListLinked(offered))
            .unwrap();
        scene.verified(&signed)
    };
    let first = {
        let signed = scene
            .sign(&[&first], &[], OwnListChange::ListLinked(other))
            .unwrap();
        scene.verified(&signed)
    };
    let signed = scene
        .sign(&[&first], &[offered], OwnListChange::Rejoin)
        .unwrap();
    assert_eq!(signed.intended().intended_listing(), None);
    assert_eq!(intended_revocations(signed.intended()), vec![offered]);
    let devices = scene.verified(&signed).list().devices().clone();
    assert!(matches!(
        devices.status(&offered),
        Some(DeviceStatus::Revoked(_))
    ));
    assert!(matches!(
        devices.status(&other),
        Some(DeviceStatus::Active(_))
    ));
}

/// The list that holds `own` and a linked device, and the linked key.
fn with_a_linked_device(
    scene: &Scene,
    own: &DeviceAuthKey,
) -> (VerifiedOwnList, DeviceAuthPublicKey) {
    let first = scene.first_list(own);
    let linked = key();
    let signed = scene
        .sign(&[&first], &[], OwnListChange::ListLinked(linked))
        .unwrap();
    (scene.verified(&signed), linked)
}

#[test]
fn a_revocation_the_user_chose_records_the_revoked_key_as_the_intended_change() {
    let scene = scene(1);
    let (with_linked, linked) = with_a_linked_device(&scene, &own_key());
    let signed = scene
        .sign(&[&with_linked], &[], OwnListChange::RevokeChosen(linked))
        .unwrap();
    assert_eq!(signed.intended().intended_listing(), None);
    assert_eq!(intended_revocations(signed.intended()), vec![linked]);
    assert!(matches!(
        scene.verified(&signed).list().devices().status(&linked),
        Some(DeviceStatus::Revoked(_))
    ));
}

#[test]
fn removing_this_device_records_its_own_key_as_the_intended_change() {
    let scene = scene(1);
    let own_private = own_key();
    let (with_linked, _linked) = with_a_linked_device(&scene, &own_private);
    let own = own_private.public_key().unwrap();
    let signed = scene
        .sign(&[&with_linked], &[], OwnListChange::RemoveThisDevice(own))
        .unwrap();
    assert_eq!(signed.intended().intended_listing(), None);
    assert_eq!(intended_revocations(signed.intended()), vec![own]);
    assert!(matches!(
        scene.verified(&signed).list().devices().status(&own),
        Some(DeviceStatus::Revoked(_))
    ));
}

#[test]
fn a_recovery_revoking_its_own_key_records_no_intended_change() {
    let scene = scene(1);
    let own_private = own_key();
    let (with_linked, _linked) = with_a_linked_device(&scene, &own_private);
    let own = own_private.public_key().unwrap();
    let signed = scene
        .sign(&[&with_linked], &[], OwnListChange::RevokeOwn(own))
        .unwrap();
    assert_eq!(signed.intended().intended_listing(), None);
    assert_eq!(signed.intended().intended_revocations(), []);
    assert!(matches!(
        scene.verified(&signed).list().devices().status(&own),
        Some(DeviceStatus::Revoked(_))
    ));
}

#[test]
fn a_revocation_the_user_chose_joins_the_failure_rule_tombstones_in_one_intent() {
    let scene = scene(1);
    let (with_linked, linked) = with_a_linked_device(&scene, &own_key());
    let offered = key();
    let with_offered = {
        let signed = scene
            .sign(&[&with_linked], &[], OwnListChange::ListLinked(offered))
            .unwrap();
        scene.verified(&signed)
    };
    let signed = scene
        .sign(
            &[&with_offered],
            &[offered],
            OwnListChange::RevokeChosen(linked),
        )
        .unwrap();
    let mut expected = vec![linked, offered];
    expected.sort_by_key(DeviceAuthPublicKey::serialize);
    assert_eq!(intended_revocations(signed.intended()), expected);
}

#[test]
fn a_revocation_the_user_chose_records_no_tombstone_another_device_made() {
    let scene = scene(1);
    let (with_linked, _linked) = with_a_linked_device(&scene, &own_key());
    let (other, chosen) = (key(), key());
    let with_both = {
        let first = scene
            .sign(&[&with_linked], &[], OwnListChange::ListLinked(other))
            .unwrap();
        let first = scene.verified(&first);
        let second = scene
            .sign(&[&first], &[], OwnListChange::ListLinked(chosen))
            .unwrap();
        scene.verified(&second)
    };
    // Another device revoked `other`: the join carries that tombstone.
    let revoked_by_a_sibling = {
        let signed = scene
            .sign(&[&with_both], &[], OwnListChange::RevokeChosen(other))
            .unwrap();
        scene.verified(&signed)
    };

    let signed = scene
        .sign(
            &[&revoked_by_a_sibling],
            &[],
            OwnListChange::RevokeChosen(chosen),
        )
        .unwrap();

    assert_eq!(intended_revocations(signed.intended()), vec![chosen]);
}

#[test]
fn a_list_that_does_not_verify_under_the_account_keys_builds_no_own_list() {
    let (mine, other) = (scene(1), scene_of(OTHER_SEED, 1));
    let foreign = other.first_list(&own_key());
    assert!(VerifiedOwnList::verify(foreign.bytes().to_vec(), &mine.keys).is_err());
    assert!(VerifiedOwnList::verify(vec![0; 8], &mine.keys).is_err());
}
