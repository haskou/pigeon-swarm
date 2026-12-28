// SPDX-License-Identifier: AGPL-3.0-only
//! The refusal order of a `HandleEntry` (spec 3.6.4) and its signer, with real
//! keys and real signatures. The exact work of the refusals that must cost no
//! signature, and of each signature refusal, is in `tests/work_count.rs`.

use pigeon_proto::identity_records::IDENTITY_DOC_DOMAIN;

use super::*;
use crate::handle::index_key::HandleSuffix;
use crate::mothers::{self, Account, SignatureHalf};

/// The verifier's clock in these tests, Unix seconds.
const NOW: u64 = 1_800_000_000;
/// The default skew of spec 3.6.4: 5 minutes.
const SKEW: u64 = 300;
const FULL: IndexKind = IndexKind::FullHandle;
const NAME: IndexKind = IndexKind::Name;
/// Every record a device signs: an entry and a withdrawal, each for one index.
const SIGNED_KINDS: [(HandleKind, IndexKind); 4] = [
    (HandleKind::Entry, FULL),
    (HandleKind::Withdrawal, FULL),
    (HandleKind::Entry, NAME),
    (HandleKind::Withdrawal, NAME),
];

fn account_a() -> Account {
    Account::of(mothers::provisioning_a())
}

fn account_b() -> Account {
    Account::of(mothers::provisioning_b())
}

fn rules() -> HandleEntryRules {
    let reserved = ReservedNames::new(["pigeon", "admin", "root"]).expect("canonical list");
    HandleEntryRules::new(reserved, SKEW)
}

fn network(id: &[u8]) -> NetworkId {
    NetworkId::new(id.to_vec()).expect("network id")
}

fn name(text: &str) -> HandleName {
    HandleName::from_canonical(text.as_bytes()).expect("canonical")
}

fn full_key(account: &Account, text: &str) -> HandleIndexKey {
    HandleIndexKey::full_handle(&name(text), &HandleSuffix::of(account.keys().account_id()))
}

/// The right key of `text` of `account` in the index `index`, by the two functions a reader has.
fn right_key(account: &Account, text: &str, index: IndexKind) -> HandleIndexKey {
    match index {
        IndexKind::FullHandle => full_key(account, text),
        IndexKind::Name => HandleIndexKey::name(&name(text)),
    }
}

const fn other(index: IndexKind) -> IndexKind {
    match index {
        IndexKind::FullHandle => NAME,
        IndexKind::Name => FULL,
    }
}

/// A record of `account` for `text` under its full-handle key in network `net`, published at `at`.
fn signed(account: &Account, kind: HandleKind, text: &str, at: u64) -> Vec<u8> {
    signed_for(account, kind, FULL, text, at)
}

/// As [`signed`], for the key of `index`.
fn signed_for(
    account: &Account,
    kind: HandleKind,
    index: IndexKind,
    text: &str,
    at: u64,
) -> Vec<u8> {
    account
        .signer()
        .handle_entry(&HandleEntryDraft {
            kind,
            index,
            name: &name(text),
            network_id: &network(b"net"),
            version: 1,
            clock_now: at,
            supersedes: None,
        })
        .expect("signed")
}

/// Checks `bytes` in network `net` under `key` at [`NOW`].
fn verify_under(
    bytes: &[u8],
    key: &HandleIndexKey,
) -> Result<VerifiedHandleEntry, HandleEntryError> {
    let network_id = network(b"net");
    let context = HandleEntryContext {
        network_id: &network_id,
        received_under: key,
        now: NOW,
    };
    VerifiedHandleEntry::verify(bytes, &rules(), &context)
}

/// `bytes` re-encoded after `change` of its fields, without signing again.
fn tampered(bytes: &[u8], change: impl FnOnce(&mut HandleEntry)) -> Vec<u8> {
    let mut entry = SignedHandleEntry::decode(bytes).expect("decodes");
    change(&mut entry.fields);
    entry.encode()
}

#[test]
fn an_entry_verifies_under_its_full_handle_key_with_its_own_values() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Entry, "alice", NOW);
    let key = full_key(&account, "alice");
    let entry = verify_under(&bytes, &key).expect("valid");
    assert_eq!(entry.account_id(), account.keys().account_id());
    assert_eq!(entry.kind(), HandleKind::Entry);
    assert_eq!(entry.name(), &name("alice"));
    assert_eq!(entry.network_id(), &network(b"net"));
    assert_eq!(entry.version(), 1);
    assert_eq!(entry.published_at(), NOW);
    assert_eq!(entry.index_key(), &key);
    assert_eq!(entry.bytes(), bytes.as_slice());
}

#[test]
fn a_withdrawal_goes_through_the_same_order_and_verifies() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Withdrawal, "alice", NOW);
    let entry = verify_under(&bytes, &full_key(&account, "alice")).expect("valid");
    assert_eq!(entry.kind(), HandleKind::Withdrawal);
}

#[test]
fn signing_the_same_fields_twice_gives_two_records_that_both_verify() {
    let account = account_a();
    let first = signed(&account, HandleKind::Entry, "alice", NOW);
    let second = signed(&account, HandleKind::Entry, "alice", NOW);
    assert_ne!(first, second);
    assert!(verify_under(&second, &full_key(&account, "alice")).is_ok());
}

#[test]
fn a_non_canonical_encoding_is_refused_at_step_two() {
    let account = account_a();
    let mut bytes = signed(&account, HandleKind::Entry, "alice", NOW);
    bytes.push(0);
    assert_eq!(
        verify_under(&bytes, &full_key(&account, "alice")).err(),
        Some(HandleEntryError::Encoding(
            HandleEntryEncodingError::TrailingBytes(1)
        ))
    );
}

#[test]
fn a_name_that_is_not_canonical_is_refused_and_never_normalised() {
    let account = account_a();
    let bytes = tampered(
        &signed(&account, HandleKind::Entry, "alice", NOW),
        |fields| {
            fields.name = HandleNameField::new(b"Alice".to_vec()).expect("short");
        },
    );
    assert_eq!(
        verify_under(&bytes, &full_key(&account, "alice")).err(),
        Some(HandleEntryError::Name(HandleNameError::InvalidCharacter))
    );
}

#[test]
fn a_reserved_name_is_refused_by_the_verifier() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Entry, "admin", NOW);
    assert_eq!(
        verify_under(&bytes, &full_key(&account, "admin")).err(),
        Some(HandleEntryError::Name(HandleNameError::Reserved))
    );
}

#[test]
fn an_entry_of_another_network_is_refused() {
    let account = account_a();
    let bytes = tampered(
        &signed(&account, HandleKind::Entry, "alice", NOW),
        |fields| {
            fields.network_id = network(b"other");
        },
    );
    assert_eq!(
        verify_under(&bytes, &full_key(&account, "alice")).err(),
        Some(HandleEntryError::WrongNetwork)
    );
}

#[test]
fn published_at_may_be_ahead_by_the_skew_and_not_one_second_more() {
    let account = account_a();
    let key = full_key(&account, "alice");
    let at_skew = signed(&account, HandleKind::Entry, "alice", NOW + SKEW);
    assert!(verify_under(&at_skew, &key).is_ok());
    let beyond = signed(&account, HandleKind::Entry, "alice", NOW + SKEW + 1);
    assert_eq!(
        verify_under(&beyond, &key).err(),
        Some(HandleEntryError::PublishedInFuture)
    );
}

#[test]
fn a_time_is_usable_up_to_the_clock_plus_the_skew_and_not_one_second_more() {
    let rules = rules();
    for (stored, now, usable) in [
        (NOW + SKEW, NOW, NOW + SKEW),
        (NOW + SKEW + 1, NOW, 0),
        (NOW, NOW, NOW),
        (NOW - 1, NOW, NOW - 1),
        (0, NOW, 0),
        (u64::MAX, NOW, 0),
        (u64::MAX, u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX - SKEW, u64::MAX),
    ] {
        assert_eq!(
            rules.usable_published_at(stored, now),
            usable,
            "{stored} at {now}"
        );
    }
}

#[test]
fn the_usable_bound_is_the_skew_of_the_rules() {
    let reserved = ReservedNames::new(["pigeon"]).expect("canonical list");
    for skew in [60, 3_600] {
        let rules = HandleEntryRules::new(reserved.clone(), skew);
        assert_eq!(rules.usable_published_at(NOW + skew, NOW), NOW + skew);
        assert_eq!(rules.usable_published_at(NOW + skew + 1, NOW), 0);
    }
}

#[test]
fn an_entry_is_valid_for_ninety_days_and_not_one_second_more() {
    let account = account_a();
    let key = full_key(&account, "alice");
    let last_day = signed(&account, HandleKind::Entry, "alice", NOW - 7_776_000);
    assert!(verify_under(&last_day, &key).is_ok());
    let expired = signed(&account, HandleKind::Entry, "alice", NOW - 7_776_001);
    assert_eq!(
        verify_under(&expired, &key).err(),
        Some(HandleEntryError::Expired)
    );
}

#[test]
fn an_entry_under_another_full_handle_key_is_refused() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Entry, "alice", NOW);
    let other_name = full_key(&account, "alicf");
    let other_suffix = full_key(&account_b(), "alice");
    for key in [other_name, other_suffix] {
        assert_eq!(
            verify_under(&bytes, &key).err(),
            Some(HandleEntryError::WrongIndexKey)
        );
    }
}

#[test]
fn an_entry_under_another_name_key_is_refused() {
    let bytes = signed_for(&account_a(), HandleKind::Entry, NAME, "alice", NOW);
    let key = HandleIndexKey::name(&name("alicf"));
    assert_eq!(
        verify_under(&bytes, &key).err(),
        Some(HandleEntryError::WrongIndexKey)
    );
}

/// Each record under the right key of its own index and under the right key of the other one, of
/// the same name and account: only the index that was signed fits.
#[test]
fn a_record_verifies_under_the_key_of_its_signed_index_and_under_no_other() {
    let account = account_a();
    for (kind, index) in SIGNED_KINDS {
        let bytes = signed_for(&account, kind, index, "alice", NOW);
        let own_key = right_key(&account, "alice", index);
        let verified = verify_under(&bytes, &own_key).expect("under its own key");
        assert_eq!((verified.kind(), verified.index_key()), (kind, &own_key));
        assert_eq!(
            verify_under(&bytes, &right_key(&account, "alice", other(index))).err(),
            Some(HandleEntryError::WrongIndexKey),
            "{kind:?} for {index:?} under the other key"
        );
    }
}

/// The hash of the right key under the wrong index is another key too: the comparison takes the
/// index and the hash.
#[test]
fn a_record_under_its_own_hash_in_the_other_index_is_refused() {
    let account = account_a();
    for (kind, index) in SIGNED_KINDS {
        let bytes = signed_for(&account, kind, index, "alice", NOW);
        let hash = *right_key(&account, "alice", index).as_bytes();
        assert_eq!(
            verify_under(&bytes, &HandleIndexKey::received(other(index), hash)).err(),
            Some(HandleEntryError::WrongIndexKey),
            "{kind:?} for {index:?}"
        );
    }
}

/// A copy whose kind byte was changed to fit the other key passes the key check, and the index is
/// under both signatures.
#[test]
fn a_record_moved_to_the_other_index_without_signing_again_is_an_invalid_signature() {
    let account = account_a();
    for (kind, index) in SIGNED_KINDS {
        let bytes = signed_for(&account, kind, index, "alice", NOW);
        let moved = tampered(&bytes, |fields| fields.index = other(index).into());
        assert_eq!(moved.len(), bytes.len());
        assert_ne!(moved[0], bytes[0], "the kind byte names the index");
        assert_eq!(moved[1..], bytes[1..]);
        assert_eq!(
            verify_under(&moved, &right_key(&account, "alice", other(index))).err(),
            Some(HandleEntryError::InvalidSignature),
            "{kind:?} signed for {index:?}"
        );
    }
}

#[test]
fn an_entry_signed_under_another_domain_is_refused() {
    let account = account_a();
    let entry = SignedHandleEntry::decode(&signed(&account, HandleKind::Entry, "alice", NOW))
        .expect("decodes");
    let signature = dual_sign(
        account.identity(),
        account.identity_pq(),
        IDENTITY_DOC_DOMAIN,
        &entry.fields.signed_fields(),
    )
    .expect("signed");
    let moved = SignedHandleEntry {
        fields: entry.fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    };
    assert_eq!(
        verify_under(&moved.encode(), &full_key(&account, "alice")).err(),
        Some(HandleEntryError::InvalidSignature)
    );
}

#[test]
fn an_earlier_step_wins_over_a_later_one() {
    let account = account_a();
    let other = account_b();
    // Another network (step 4) and another account (step 7): step 4 is reported.
    let bytes = tampered(
        &signed(&account, HandleKind::Entry, "alice", NOW),
        |fields| {
            fields.network_id = network(b"other");
            fields.account_id = other.account_id_bytes();
        },
    );
    assert_eq!(
        verify_under(&bytes, &full_key(&account, "alice")).err(),
        Some(HandleEntryError::WrongNetwork)
    );
}

#[test]
fn the_debug_form_shows_the_counters_and_no_key_bytes() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Entry, "alice", NOW);
    let entry = verify_under(&bytes, &full_key(&account, "alice")).expect("valid");
    let text = format!("{entry:?}");
    let account_prefix = crate::hex::encode(&account.account_id_bytes()[..4]);
    for expected in [
        "VerifiedHandleEntry(PendingHandleEntry",
        "version: 1",
        account_prefix.as_str(),
    ] {
        assert!(text.contains(expected), "{expected} in {text}");
    }
    let key_start = crate::hex::encode(&account.keys().identity_public_key().serialize()[..8]);
    assert!(!text.contains(&key_start), "{text}");
}

#[test]
fn a_pending_entry_shows_what_the_node_checks_before_the_signatures() {
    let account = account_a();
    let bytes = signed(&account, HandleKind::Withdrawal, "alice", NOW);
    let network_id = network(b"net");
    let key = full_key(&account, "alice");
    let context = HandleEntryContext {
        network_id: &network_id,
        received_under: &key,
        now: NOW,
    };
    let pending = PendingHandleEntry::check(&bytes, &rules(), &context).expect("steps 1 to 8");
    assert_eq!(pending.account_id(), account.keys().account_id());
    assert_eq!(pending.kind(), HandleKind::Withdrawal);
    assert_eq!(pending.version(), 1);
    assert_eq!(pending.published_at(), NOW);
    assert_eq!(pending.bytes(), bytes.as_slice());
}

#[test]
fn a_damaged_signature_passes_steps_one_to_eight_and_fails_verification() {
    let account = account_a();
    let entry = SignedHandleEntry::decode(&signed(&account, HandleKind::Entry, "alice", NOW))
        .expect("decodes");
    let damaged = SignedHandleEntry {
        signature: mothers::flipped_signature(&entry.signature, SignatureHalf::PostQuantum),
        fields: entry.fields,
    };
    let network_id = network(b"net");
    let key = full_key(&account, "alice");
    let context = HandleEntryContext {
        network_id: &network_id,
        received_under: &key,
        now: NOW,
    };
    let pending =
        PendingHandleEntry::check(&damaged.encode(), &rules(), &context).expect("no signature yet");
    assert_eq!(
        pending.verify_signatures().err(),
        Some(HandleEntryError::InvalidSignature)
    );
}

/// The draft of a renewal of `replaced` at version `version`, clock `clock_now`.
fn renewal<'a>(
    replaced: &'a VerifiedHandleEntry,
    text: &'a HandleName,
    network_id: &'a NetworkId,
    version: u64,
    clock_now: u64,
) -> HandleEntryDraft<'a> {
    HandleEntryDraft {
        kind: HandleKind::Entry,
        index: FULL,
        name: text,
        network_id,
        version,
        clock_now,
        supersedes: Some(replaced),
    }
}

fn held_alice(account: &Account) -> VerifiedHandleEntry {
    let bytes = signed(account, HandleKind::Entry, "alice", NOW);
    verify_under(&bytes, &full_key(account, "alice")).expect("valid")
}

#[test]
fn a_replacement_takes_the_later_of_the_clock_and_the_replaced_published_at() {
    let account = account_a();
    let held = held_alice(&account);
    let alice = name("alice");
    let net = network(b"net");
    let behind = account
        .signer()
        .handle_entry(&renewal(&held, &alice, &net, 2, NOW - 60))
        .expect("signed");
    let ahead = account
        .signer()
        .handle_entry(&renewal(&held, &alice, &net, 2, NOW + 60))
        .expect("signed");
    let published = |bytes: &[u8]| SignedHandleEntry::decode(bytes).expect("decodes").fields;
    assert_eq!(published(&behind).published_at, NOW);
    assert_eq!(published(&ahead).published_at, NOW + 60);
    assert_eq!(published(&ahead).version, 2);
}

#[test]
fn a_replacement_needs_a_higher_version() {
    let account = account_a();
    let held = held_alice(&account);
    let alice = name("alice");
    let net = network(b"net");
    assert_eq!(
        account
            .signer()
            .handle_entry(&renewal(&held, &alice, &net, 1, NOW)),
        Err(HandleEntryError::NotNewer {
            received: 1,
            known: 1
        })
    );
}

#[test]
fn a_replacement_of_another_name_or_network_is_refused() {
    let account = account_a();
    let held = held_alice(&account);
    let net = network(b"net");
    let other_net = network(b"other");
    let renamed = name("alicf");
    let alice = name("alice");
    assert_eq!(
        account
            .signer()
            .handle_entry(&renewal(&held, &renamed, &net, 2, NOW)),
        Err(HandleEntryError::SupersedesOtherKey)
    );
    assert_eq!(
        account
            .signer()
            .handle_entry(&renewal(&held, &alice, &other_net, 2, NOW)),
        Err(HandleEntryError::SupersedesOtherKey)
    );
}

#[test]
fn a_replacement_of_a_record_of_the_other_index_is_refused() {
    let account = account_a();
    let alice = name("alice");
    let net = network(b"net");
    for index in [FULL, NAME] {
        let bytes = signed_for(&account, HandleKind::Entry, index, "alice", NOW);
        let held = verify_under(&bytes, &right_key(&account, "alice", index)).expect("valid");
        let draft = |index| HandleEntryDraft {
            index,
            ..renewal(&held, &alice, &net, 2, NOW)
        };
        assert_eq!(
            account.signer().handle_entry(&draft(other(index))),
            Err(HandleEntryError::SupersedesOtherKey),
            "a record for {index:?}"
        );
        assert!(account.signer().handle_entry(&draft(index)).is_ok());
    }
}

#[test]
fn a_replacement_of_another_account_s_record_is_refused() {
    let held = held_alice(&account_b());
    let alice = name("alice");
    let net = network(b"net");
    assert_eq!(
        account_a()
            .signer()
            .handle_entry(&renewal(&held, &alice, &net, 2, NOW)),
        Err(HandleEntryError::WrongAccount)
    );
}

/// A name on the list of [`rules`].
const RESERVED: &str = "admin";

/// What steps 1 to 8 say of `bytes` in network `net` under `key` at [`NOW`].
fn check_under(bytes: &[u8], key: &HandleIndexKey) -> Result<PendingHandleEntry, HandleEntryError> {
    let network_id = network(b"net");
    let context = HandleEntryContext {
        network_id: &network_id,
        received_under: key,
        now: NOW,
    };
    PendingHandleEntry::check(bytes, &rules(), &context)
}

/// Whether the checked record says its name is reserved, or the step that refused it.
fn reserved_verdict(bytes: &[u8], key: &HandleIndexKey) -> Result<bool, HandleEntryError> {
    check_under(bytes, key).map(|pending| pending.is_name_reserved())
}

/// The refusal of a withdrawal of account A under [`RESERVED`], after `change` of its fields.
fn refusal_of_a_reserved_withdrawal(
    change: impl FnOnce(&mut HandleEntry),
) -> Option<HandleEntryError> {
    let account = account_a();
    let bytes = tampered(
        &signed(&account, HandleKind::Withdrawal, RESERVED, NOW),
        change,
    );
    check_under(&bytes, &full_key(&account, RESERVED)).err()
}

#[test]
fn a_withdrawal_under_a_reserved_name_is_taken_and_says_that_the_name_is_reserved() {
    let account = account_a();
    for index in [FULL, NAME] {
        let bytes = signed_for(&account, HandleKind::Withdrawal, index, RESERVED, NOW);
        let key = right_key(&account, RESERVED, index);
        assert_eq!(reserved_verdict(&bytes, &key), Ok(true), "{index:?}");
        let verified = verify_under(&bytes, &key).expect("both signatures verify");
        assert_eq!(
            (verified.kind(), verified.name()),
            (HandleKind::Withdrawal, &name(RESERVED))
        );
    }
}

#[test]
fn a_record_under_a_free_name_says_that_the_name_is_not_reserved() {
    let account = account_a();
    for (kind, index) in SIGNED_KINDS {
        let bytes = signed_for(&account, kind, index, "alice", NOW);
        let key = right_key(&account, "alice", index);
        assert_eq!(
            reserved_verdict(&bytes, &key),
            Ok(false),
            "{kind:?} {index:?}"
        );
    }
}

#[test]
fn an_entry_under_a_reserved_name_is_refused_by_its_name_in_both_indexes() {
    let account = account_a();
    for index in [FULL, NAME] {
        let bytes = signed_for(&account, HandleKind::Entry, index, RESERVED, NOW);
        assert_eq!(
            reserved_verdict(&bytes, &right_key(&account, RESERVED, index)),
            Err(HandleEntryError::Name(HandleNameError::Reserved)),
            "{index:?}"
        );
    }
}

#[test]
fn a_withdrawal_with_a_name_that_is_not_canonical_is_refused_by_its_name() {
    let refusal = refusal_of_a_reserved_withdrawal(|fields| {
        fields.name = HandleNameField::new(b"Admin".to_vec()).expect("short");
    });
    assert_eq!(
        refusal,
        Some(HandleEntryError::Name(HandleNameError::InvalidCharacter))
    );
}

#[test]
fn a_withdrawal_under_a_reserved_name_of_another_network_is_refused() {
    let refusal = refusal_of_a_reserved_withdrawal(|fields| fields.network_id = network(b"other"));
    assert_eq!(refusal, Some(HandleEntryError::WrongNetwork));
}

#[test]
fn a_withdrawal_under_a_reserved_name_is_refused_outside_the_time_window_only() {
    let account = account_a();
    let key = full_key(&account, RESERVED);
    let oldest = NOW - HANDLE_ENTRY_LIFETIME_SECONDS;
    for (at, verdict) in [
        (NOW + SKEW, Ok(true)),
        (NOW + SKEW + 1, Err(HandleEntryError::PublishedInFuture)),
        (oldest, Ok(true)),
        (oldest - 1, Err(HandleEntryError::Expired)),
    ] {
        let bytes = signed(&account, HandleKind::Withdrawal, RESERVED, at);
        assert_eq!(reserved_verdict(&bytes, &key), verdict, "{at}");
    }
}

#[test]
fn a_withdrawal_under_a_reserved_name_with_a_key_that_is_not_valid_is_refused() {
    let refusal = refusal_of_a_reserved_withdrawal(|fields| fields.identity_public_key[0] ^= 0xff);
    assert_eq!(refusal, Some(HandleEntryError::InvalidKey));
}

#[test]
fn a_withdrawal_under_a_reserved_name_of_another_account_is_refused() {
    let other = account_b();
    let claimed = refusal_of_a_reserved_withdrawal(|fields| {
        fields.account_id = other.account_id_bytes();
    });
    let other_pq_key = refusal_of_a_reserved_withdrawal(|fields| {
        *fields.identity_pq_public_key = *other.keys().identity_pq_public_key().as_bytes();
    });
    assert_eq!(
        [claimed, other_pq_key],
        [Some(HandleEntryError::WrongAccount); 2]
    );
}

#[test]
fn a_withdrawal_under_a_reserved_name_is_refused_under_every_other_key() {
    let account = account_a();
    for index in [FULL, NAME] {
        let bytes = signed_for(&account, HandleKind::Withdrawal, index, RESERVED, NOW);
        for key in [
            right_key(&account, RESERVED, other(index)),
            right_key(&account, "alice", index),
        ] {
            assert_eq!(
                reserved_verdict(&bytes, &key),
                Err(HandleEntryError::WrongIndexKey),
                "{index:?}"
            );
        }
    }
}

#[test]
fn a_withdrawal_under_a_reserved_name_with_one_false_signature_does_not_verify() {
    let account = account_a();
    let key = full_key(&account, RESERVED);
    for half in [SignatureHalf::Classical, SignatureHalf::PostQuantum] {
        let bytes = signed(&account, HandleKind::Withdrawal, RESERVED, NOW);
        let record = SignedHandleEntry::decode(&bytes).expect("decodes");
        let damaged = SignedHandleEntry {
            signature: mothers::flipped_signature(&record.signature, half),
            fields: record.fields,
        };
        assert_eq!(
            verify_under(&damaged.encode(), &key).err(),
            Some(HandleEntryError::InvalidSignature)
        );
    }
}
