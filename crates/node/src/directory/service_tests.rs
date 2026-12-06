// SPDX-License-Identifier: AGPL-3.0-only
//! The directory service over real stores on a real file, with real signed
//! records (ADR 0014 sections 2.2, 2.4, 2.6, 2.7). The record checks
//! themselves are tested with the stores; these tests say what the protocol
//! does with them: which store a request reaches, which intake an
//! `IdentityDoc` takes, and what each outcome looks like on the wire.

use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_proto::identity_records::MAX_RECORD_BYTES;

use super::answer::NETWORK_NOT_LISTED_CODE;
use super::test_support::{
    Account, Device, Fixture, SERVED, answer, fetch, open_admission, publish, service_over_profiles,
};
use crate::records::RecordPublishOutcome;
use crate::records::identity_doc::{IdentityAdmission, IdentityDocStore as _};

fn error(code: ErrorCode) -> DirectoryResponse {
    DirectoryResponse::error(code)
}

fn fetched(response: DirectoryResponse) -> Vec<u8> {
    match response {
        DirectoryResponse::FetchRecord { record } => record,
        other => panic!("expected a record, got {other:?}"),
    }
}

// The write path of an IdentityDoc.

#[test]
fn a_first_identity_doc_is_refused_on_a_node_that_does_not_allow_new_identities() {
    let node = Fixture::new(IdentityAdmission::Closed);
    let alice = Account::alice();
    let doc = alice.doc(1, &[SERVED]);
    assert_eq!(
        node.send(publish(RecordKind::IdentityDoc, doc.clone())),
        error(ErrorCode::RegistrationClosed)
    );
    assert_eq!(
        node.send(fetch(RecordKind::IdentityDoc, &alice)),
        error(ErrorCode::NotFound)
    );
}

#[test]
fn the_intake_that_skips_the_policy_would_have_taken_the_same_document() {
    // The control of the test above: the document is valid, and the store's
    // other intake (the one a replica or bridge channel would hold, not built)
    // takes it. So the refusal comes from the path the protocol uses, and the
    // protocol has no way to the other.
    let node = Fixture::new(IdentityAdmission::Closed);
    let doc = Account::alice().doc(1, &[SERVED]);
    assert_eq!(
        node.replica_docs().publish(&doc).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
}

#[test]
fn a_first_identity_doc_is_taken_on_an_open_node_and_served_back_unchanged() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    let doc = alice.doc(1, &[SERVED]);
    assert_eq!(
        node.send(publish(RecordKind::IdentityDoc, doc.clone())),
        DirectoryResponse::PublishRecord { version: 1 }
    );
    assert_eq!(
        fetched(node.send(fetch(RecordKind::IdentityDoc, &alice))),
        doc
    );
}

#[test]
fn the_identity_quota_refuses_the_identity_after_the_last_place() {
    let node = Fixture::new(open_admission(1));
    node.admit(&Account::alice());
    assert_eq!(
        node.send(publish(
            RecordKind::IdentityDoc,
            Account::bob().doc(1, &[SERVED])
        )),
        error(ErrorCode::QuotaExceeded)
    );
}

#[test]
fn a_first_identity_doc_that_lists_another_network_gets_code_10_and_is_not_stored() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    assert_eq!(
        node.send(publish(
            RecordKind::IdentityDoc,
            alice.doc(1, &["elsewhere"])
        )),
        error(ErrorCode::NetworkNotListed)
    );
    assert_eq!(NETWORK_NOT_LISTED_CODE, ErrorCode::NetworkNotListed);
    assert_eq!(
        node.send(fetch(RecordKind::IdentityDoc, &alice)),
        error(ErrorCode::NotFound)
    );
}

#[test]
fn a_closed_node_answers_registration_closed_before_the_network_is_looked_at() {
    let node = Fixture::new(IdentityAdmission::Closed);
    assert_eq!(
        node.send(publish(
            RecordKind::IdentityDoc,
            Account::alice().doc(1, &["elsewhere"])
        )),
        error(ErrorCode::RegistrationClosed)
    );
}

#[test]
fn on_a_full_node_the_network_is_refused_before_the_quota() {
    let node = Fixture::new(open_admission(1));
    node.admit(&Account::alice());
    let bob = Account::bob();
    assert_eq!(
        node.send(publish(RecordKind::IdentityDoc, bob.doc(1, &["elsewhere"]))),
        error(ErrorCode::NetworkNotListed)
    );
    assert_eq!(
        node.send(publish(RecordKind::IdentityDoc, bob.doc(1, &[SERVED]))),
        error(ErrorCode::QuotaExceeded)
    );
}

#[test]
fn an_update_of_a_known_account_that_drops_this_network_is_still_accepted() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    assert_eq!(
        node.send(publish(
            RecordKind::IdentityDoc,
            alice.doc(2, &["elsewhere"])
        )),
        DirectoryResponse::PublishRecord { version: 2 }
    );
}

#[test]
fn an_update_of_a_known_account_is_taken_whatever_networks_it_lists() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    assert_eq!(
        node.send(publish(RecordKind::IdentityDoc, alice.doc(2, &[]))),
        DirectoryResponse::PublishRecord { version: 2 }
    );
}

#[test]
fn a_document_sent_under_another_kind_creates_no_account() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    let doc = alice.doc(1, &[SERVED]);
    for kind in [RecordKind::DeviceList, RecordKind::Profile] {
        let answer = node.send(publish(kind, doc.clone()));
        assert!(
            matches!(
                answer,
                DirectoryResponse::Error {
                    code: ErrorCode::Invalid | ErrorCode::UnknownAccount,
                    ..
                }
            ),
            "{kind:?}: {answer:?}"
        );
    }
    assert_eq!(
        node.send(fetch(RecordKind::IdentityDoc, &alice)),
        error(ErrorCode::NotFound)
    );
}

// The other records.

#[test]
fn a_device_list_needs_the_identity_doc_first() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    let device = Device::new(1);
    let list = alice.list(1, &[&device]);
    assert_eq!(
        node.send(publish(RecordKind::DeviceList, list.clone())),
        error(ErrorCode::UnknownAccount)
    );
    node.admit(&alice);
    assert_eq!(
        node.send(publish(RecordKind::DeviceList, list.clone())),
        DirectoryResponse::PublishRecord { version: 1 }
    );
    assert_eq!(
        fetched(node.send(fetch(RecordKind::DeviceList, &alice))),
        list
    );
}

#[test]
fn a_device_list_below_the_floor_is_stale_with_the_floor() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    let device = Device::new(1);
    for version in [1, 2] {
        let list = alice.list(version, &[&device]);
        assert_eq!(
            node.send(publish(RecordKind::DeviceList, list)),
            DirectoryResponse::PublishRecord { version }
        );
    }
    assert_eq!(
        node.send(publish(RecordKind::DeviceList, alice.list(1, &[&device]))),
        DirectoryResponse::stale(2)
    );
}

#[test]
fn a_profile_is_stored_and_served_by_its_own_store() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    let profile = alice.profile(1, "Alice");
    assert_eq!(
        node.send(publish(RecordKind::Profile, profile.clone())),
        DirectoryResponse::PublishRecord { version: 1 }
    );
    assert_eq!(
        fetched(node.send(fetch(RecordKind::Profile, &alice))),
        profile
    );
    assert_eq!(
        node.send(fetch(RecordKind::DeviceList, &alice)),
        error(ErrorCode::NotFound)
    );
}

#[test]
fn a_record_that_is_not_stored_is_not_found_for_every_kind() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    for kind in [
        RecordKind::IdentityDoc,
        RecordKind::DeviceList,
        RecordKind::Profile,
    ] {
        assert_eq!(
            node.send(fetch(kind, &alice)),
            error(ErrorCode::NotFound),
            "{kind:?}"
        );
    }
}

// Bundles and one-time prekeys.

/// Alice on an open node, with a device 1 that her list authorizes.
fn node_with_device() -> (Fixture, Account, Device) {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    let device = Device::new(1);
    assert_eq!(
        node.send(publish(RecordKind::DeviceList, alice.list(1, &[&device]))),
        DirectoryResponse::PublishRecord { version: 1 }
    );
    (node, alice, device)
}

fn fetch_bundle(node: &Fixture, requester: u32, alice: &Account) -> DirectoryResponse {
    answer(
        &node.service,
        &Fixture::requester(requester),
        DirectoryRequest::FetchBundle {
            account_id: alice.account_id_bytes(),
            device_id: 1,
        },
    )
    .expect("a fetch is answered")
}

fn served(response: DirectoryResponse) -> (DeviceBundle, Option<u32>) {
    match response {
        DirectoryResponse::FetchBundle {
            bundle,
            one_time_prekey,
        } => (*bundle, one_time_prekey.map(|key| key.id)),
        other => panic!("expected a bundle, got {other:?}"),
    }
}

#[test]
fn a_bundle_of_a_key_that_is_not_in_the_device_list_is_refused() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    node.admit(&alice);
    let stranger = Device::new(1);
    assert_eq!(
        node.send(DirectoryRequest::PublishBundle(Box::new(
            alice.bundle(&stranger, 1)
        ))),
        error(ErrorCode::DeviceNotActive)
    );
}

#[test]
fn a_device_publishes_its_bundle_and_prekeys_and_a_requester_fetches_them() {
    let (node, alice, device) = node_with_device();
    let bundle = alice.bundle(&device, 1);
    assert_eq!(
        node.send(DirectoryRequest::PublishBundle(Box::new(bundle.clone()))),
        DirectoryResponse::PublishBundle { version: 1 }
    );
    assert_eq!(
        node.send(DirectoryRequest::PublishPrekeys(Box::new(
            alice.batch(&node.peer, &device, 1, 10)
        ))),
        DirectoryResponse::PublishPrekeys {
            stored: 10,
            rejected: 0
        }
    );
    let (fetched, prekey) = served(fetch_bundle(&node, 7, &alice));
    assert_eq!(fetched, bundle);
    assert!(prekey.is_some());
}

#[test]
fn a_one_time_prekey_is_handed_out_once() {
    let (node, alice, device) = node_with_device();
    node.send(DirectoryRequest::PublishBundle(Box::new(
        alice.bundle(&device, 1),
    )));
    node.send(DirectoryRequest::PublishPrekeys(Box::new(
        alice.batch(&node.peer, &device, 1, 2),
    )));
    let (_, first) = served(fetch_bundle(&node, 7, &alice));
    let (_, second) = served(fetch_bundle(&node, 8, &alice));
    let (_, third) = served(fetch_bundle(&node, 9, &alice));
    assert!(first.is_some() && second.is_some() && first != second);
    assert_eq!(
        third, None,
        "the pool is empty: the bundle comes without one"
    );
}

#[test]
fn a_connection_with_no_ip_source_is_served_the_bundle_without_a_prekey() {
    let (node, alice, device) = node_with_device();
    node.send(DirectoryRequest::PublishBundle(Box::new(
        alice.bundle(&device, 1),
    )));
    node.send(DirectoryRequest::PublishPrekeys(Box::new(
        alice.batch(&node.peer, &device, 1, 5),
    )));
    let requester = super::Requester {
        source: None,
        ..Fixture::requester(1)
    };
    let fetched = answer(
        &node.service,
        &requester,
        DirectoryRequest::FetchBundle {
            account_id: alice.account_id_bytes(),
            device_id: 1,
        },
    )
    .expect("a fetch is answered");
    assert_eq!(served(fetched).1, None);
}

#[test]
fn a_batch_signed_for_another_node_is_invalid() {
    let (node, alice, device) = node_with_device();
    let other_node = libp2p::PeerId::random();
    assert_eq!(
        node.send(DirectoryRequest::PublishPrekeys(Box::new(alice.batch(
            &other_node,
            &device,
            1,
            3
        )))),
        error(ErrorCode::Invalid)
    );
}

#[test]
fn a_device_that_never_published_has_no_bundle() {
    let (node, alice, _device) = node_with_device();
    assert_eq!(fetch_bundle(&node, 7, &alice), error(ErrorCode::NotFound));
}

#[test]
fn a_bundle_below_the_floor_is_stale_with_the_floor() {
    let (node, alice, device) = node_with_device();
    for version in [3, 4] {
        node.send(DirectoryRequest::PublishBundle(Box::new(
            alice.bundle(&device, version),
        )));
    }
    assert_eq!(
        node.send(DirectoryRequest::PublishBundle(Box::new(
            alice.bundle(&device, 3)
        ))),
        DirectoryResponse::stale(4)
    );
}

// Requests that are not requests, and stores that fail.

#[test]
fn an_unreadable_request_is_answered_invalid() {
    let node = Fixture::new(open_admission(10));
    let unreadable = DirectoryRequest::decode_or_unreadable(&[0x2a, 0x7f, 0x01]).unwrap();
    assert_eq!(node.send(unreadable), error(ErrorCode::Invalid));
}

#[test]
fn a_store_that_cannot_answer_is_internal() {
    let (node, alice, device) = node_with_device();
    // Damage the stored join of the account: the node must not authorize a
    // writer from state it cannot read back (ADR 0014 section 2.4).
    rusqlite::Connection::open(&node.path)
        .unwrap()
        .execute("UPDATE device_lists SET join_state = x''", [])
        .unwrap();
    assert_eq!(
        node.send(DirectoryRequest::PublishBundle(Box::new(
            alice.bundle(&device, 1)
        ))),
        error(ErrorCode::Internal)
    );
}

/// A `Profile` store that holds `record` for every account: a store whose bytes
/// the service cannot trust to fit the `record` field.
struct ProfilesHolding {
    record: Vec<u8>,
}

impl crate::records::profile::ProfileStore for ProfilesHolding {
    fn publish(
        &self,
        _record: &[u8],
    ) -> Result<RecordPublishOutcome, crate::records::RecordStoreError> {
        unreachable!("the test only fetches")
    }

    fn fetch(
        &self,
        _account_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::records::RecordStoreError> {
        Ok(Some(self.record.clone()))
    }
}

#[test]
fn a_stored_record_over_the_record_field_is_internal_and_one_at_the_cap_is_served() {
    for (len, expected) in [
        (
            MAX_RECORD_BYTES,
            DirectoryResponse::FetchRecord {
                record: vec![7; MAX_RECORD_BYTES],
            },
        ),
        (MAX_RECORD_BYTES + 1, error(ErrorCode::Internal)),
    ] {
        let profiles = ProfilesHolding {
            record: vec![7; len],
        };
        let (service, _shares, _files) =
            service_over_profiles(std::sync::Arc::new(profiles), std::num::NonZeroUsize::MIN);
        let response = answer(
            &service,
            &Fixture::requester(1),
            fetch(RecordKind::Profile, &Account::alice()),
        );
        assert!(response == Some(expected), "stored record of {len} bytes");
    }
}
