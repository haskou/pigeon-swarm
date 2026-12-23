// SPDX-License-Identifier: AGPL-3.0-only
//! The username requests over the directory service, real stores on a real file
//! and real dual-signed records: what a publish, a lookup and a search look like
//! on the wire and which refusal each outcome gives (spec 3.6.4).

use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::HandleEntryDraft;
use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, HandleIndexKind, HandlePublishOutcome, HandleRefusedStep,
};
use pigeon_proto::handle_entry::HandleKind;

use super::test_support::{Account, Fixture, SERVED, network, open_admission};
use crate::records::identity_doc::IdentityAdmission;

const NOW: u64 = 1_800_000_000;

/// One version of an account under a name: the record signed for each of its two keys, and the
/// keys.
struct Signed {
    full_record: Vec<u8>,
    name_record: Vec<u8>,
    full_key: [u8; 32],
    name_key: [u8; 32],
}

impl Signed {
    fn key(&self, kind: HandleIndexKind) -> [u8; 32] {
        match kind {
            HandleIndexKind::FullHandle => self.full_key,
            HandleIndexKind::Name => self.name_key,
        }
    }

    /// The record signed for the key of `kind`.
    fn bytes(&self, kind: HandleIndexKind) -> &[u8] {
        match kind {
            HandleIndexKind::FullHandle => &self.full_record,
            HandleIndexKind::Name => &self.name_record,
        }
    }
}

fn signed(account: &Account, kind: HandleKind, text: &str, version: u64) -> Signed {
    let name = HandleName::from_canonical(text.as_bytes()).unwrap();
    let network = network(SERVED);
    let signed_for = |index| {
        account
            .signer()
            .handle_entry(&HandleEntryDraft {
                kind,
                index,
                name: &name,
                network_id: &network,
                version,
                clock_now: NOW,
                supersedes: None,
            })
            .unwrap()
    };
    Signed {
        full_record: signed_for(IndexKind::FullHandle),
        name_record: signed_for(IndexKind::Name),
        full_key: *HandleIndexKey::full_handle(
            &name,
            &HandleSuffix::of(account.keys().account_id()),
        )
        .as_bytes(),
        name_key: *HandleIndexKey::name(&name).as_bytes(),
    }
}

/// The request that publishes the record of `signed` for `kind` under its key.
fn publish(kind: HandleIndexKind, signed: &Signed) -> DirectoryRequest {
    publish_under(kind, signed.key(kind), signed.bytes(kind))
}

fn publish_under(kind: HandleIndexKind, key: [u8; 32], record: &[u8]) -> DirectoryRequest {
    DirectoryRequest::PublishHandle {
        index_kind: kind,
        network_id: network(SERVED),
        index_key: key,
        record: record.to_vec(),
    }
}

/// A page of a lookup (a full-handle key holds up to 8 accounts) as the default node answers it.
fn found(records: Vec<Vec<u8>>) -> DirectoryResponse {
    page(records, 8)
}

/// A page of a search (a name key holds up to 32 accounts) as the default node answers it.
fn found_by_name(records: Vec<Vec<u8>>) -> DirectoryResponse {
    page(records, 32)
}

fn page(records: Vec<Vec<u8>>, key_capacity: u32) -> DirectoryResponse {
    DirectoryResponse::FetchHandles {
        records,
        next_after: None,
        key_capacity,
    }
}

#[test]
fn a_published_record_is_looked_up_by_its_full_handle_key() {
    let node = Fixture::new(open_admission(10));
    let record = signed(&Account::alice(), HandleKind::Entry, "alice", 1);
    assert_eq!(
        node.send(publish(HandleIndexKind::FullHandle, &record)),
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Stored { version: 1 })
    );
    assert_eq!(
        node.send(DirectoryRequest::LookupHandle {
            network_id: network(SERVED),
            index_key: record.full_key,
        }),
        found(vec![record.full_record])
    );
}

#[test]
fn a_published_record_is_found_by_a_search_of_its_name_key_and_the_cursor_continues_after_the_account()
 {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    let record = signed(&alice, HandleKind::Entry, "alice", 1);
    assert_eq!(
        node.send(publish(HandleIndexKind::Name, &record)),
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Stored { version: 1 })
    );
    let search = |after| DirectoryRequest::SearchHandles {
        network_id: network(SERVED),
        name_key: record.name_key,
        after_account_id: after,
    };
    assert_eq!(
        node.send(search(None)),
        found_by_name(vec![record.name_record.clone()])
    );
    assert_eq!(
        node.send(search(Some(alice.account_id_bytes()))),
        found_by_name(Vec::new())
    );
}

#[test]
fn a_lookup_of_a_key_nobody_holds_is_an_empty_page_not_an_error() {
    let node = Fixture::new(open_admission(10));
    assert_eq!(
        node.send(DirectoryRequest::LookupHandle {
            network_id: network(SERVED),
            index_key: [7; 32],
        }),
        found(Vec::new())
    );
}

#[test]
fn an_older_version_is_answered_stale_with_the_held_one() {
    let node = Fixture::new(open_admission(10));
    let alice = Account::alice();
    let held = signed(&alice, HandleKind::Entry, "alice", 3);
    let _ = node.send(publish(HandleIndexKind::Name, &held));
    let older = signed(&alice, HandleKind::Entry, "alice", 2);
    assert_eq!(
        node.send(publish(HandleIndexKind::Name, &older)),
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Stale { current: 3 })
    );
}

#[test]
fn a_record_under_another_key_is_refused_at_the_key_step() {
    let node = Fixture::new(open_admission(10));
    let record = signed(&Account::alice(), HandleKind::Entry, "alice", 1);
    assert_eq!(
        node.send(publish_under(
            HandleIndexKind::Name,
            record.full_key,
            &record.name_record
        )),
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Refused(
            HandleRefusedStep::IndexKey
        ))
    );
}

/// The bytes a stranger read under one key, sent on the wire under the right other key.
#[test]
fn a_copy_of_a_record_under_the_other_key_of_the_name_is_refused_at_the_key_step() {
    use HandleIndexKind::{FullHandle, Name};
    for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
        for (signed_for, sent_under) in [(FullHandle, Name), (Name, FullHandle)] {
            let node = Fixture::new(open_admission(10));
            let record = signed(&Account::alice(), kind, "alice", 1);
            let copy = publish_under(sent_under, record.key(sent_under), record.bytes(signed_for));
            assert_eq!(
                node.send(copy),
                DirectoryResponse::PublishHandle(HandlePublishOutcome::Refused(
                    HandleRefusedStep::IndexKey
                )),
                "{kind:?} for {signed_for:?} under {sent_under:?}"
            );
            assert_eq!(
                node.send(publish(signed_for, &record)),
                DirectoryResponse::PublishHandle(HandlePublishOutcome::Stored { version: 1 })
            );
        }
    }
}

#[test]
fn a_node_that_takes_no_new_identity_refuses_a_handle_record_of_a_new_account() {
    let node = Fixture::new(IdentityAdmission::Closed);
    let record = signed(&Account::alice(), HandleKind::Entry, "alice", 1);
    assert_eq!(
        node.send(publish(HandleIndexKind::Name, &record)),
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Refused(
            HandleRefusedStep::NotAdmitted
        ))
    );
}
