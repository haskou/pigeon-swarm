// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a publication in progress: the four states of
//! its table, and a strict reader that never takes a damaged record for "no
//! record". A real profile, real signed bundle and batch.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_store::key_files::PlatformFiles;

use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    PendingPublication, PublicationState, RECORD_NAME,
    record::{FORMAT, MAX_NODE_ADDRESS_TEXT_BYTES},
};
use crate::profile::{Profile, ProfileError, StoredRecord, environment::Environment};
use pigeon_core::registration::resign::SignedFloor;

use crate::error::StoreCause;

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"pending publication test password";
const NODE: &[u8] = b"a node peer id";
const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-node-peer-id";
/// A Unix time at which a node took a publication, in 2026.
const FINISHED_AT: u64 = 1_790_000_000;

pub(super) struct Disk {
    directory: tempfile::TempDir,
    pub(super) profile: Profile,
}

pub(super) fn disk() -> Disk {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
    Disk { directory, profile }
}

impl Disk {
    /// A start of the application whose wall clock reads `clock`: the profile is
    /// dropped and opened again from its files.
    pub(super) fn reopened_at(self, clock: &ManualClock) -> Result<Self, ProfileError> {
        let (directory, opened) = self.reopen_keeping_the_files(clock);
        opened.map(|profile| Self { directory, profile })
    }

    /// As [`Disk::reopened_at`], keeping the directory of the profile whatever
    /// the open answers, for a test that looks at the files after a refusal.
    pub(super) fn reopen_keeping_the_files(
        self,
        clock: &ManualClock,
    ) -> (tempfile::TempDir, Result<Profile, ProfileError>) {
        let Self { directory, profile } = self;
        drop(profile);
        let opened = Profile::open_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &crate::test_support::seed::from_provisioning(SEED).unwrap(),
            &PlatformFiles,
            &Environment::for_open().with_wall_clock(clock.wall_clock()),
        );
        (directory, opened)
    }
}

/// A real signed bundle and batch of the profile's device, and the private
/// halves that go with them.
pub(super) fn publication(profile: &Profile) -> (PendingPublication, PrivatePrekeys) {
    publication_at(profile, 1, 1)
}

/// As [`publication`], signed at `bundle_version` and `batch_sequence`: a device
/// that signed more than once before it stopped.
pub(super) fn publication_at(
    profile: &Profile,
    bundle_version: u64,
    batch_sequence: u64,
) -> (PendingPublication, PrivatePrekeys) {
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();
    let identity = seed.identity().unwrap();
    let own_keys = pigeon_core::account::seed_account_keys(&seed).unwrap();
    let account_id = *own_keys.account_id();
    let device_id = profile.device_id();
    let key: &DeviceAuthKey = profile.device_key_for_test();
    let (public, mut private) = generate_static_prekeys_with_registration_id(
        &identity,
        device_id.to_crypto(),
        profile.signer().registration_id(),
        &SystemClock,
    )
    .unwrap();
    let bundle = sign_device_bundle(key, &own_keys, bundle_version, &public).unwrap();
    let (one_time, secrets) = generate_one_time_prekeys(2, &|_| false).unwrap();
    let batch = sign_prekey_batch(
        key,
        NODE,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: device_id.to_crypto(),
            sequence: batch_sequence,
            one_time_prekeys: one_time,
        },
    )
    .unwrap();
    private.add_one_time_prekeys(secrets).unwrap();
    (
        PendingPublication::new(NODE.to_vec(), ADDRESS.to_owned(), bundle, batch),
        private,
    )
}

#[test]
fn a_profile_that_started_nothing_is_fresh() {
    let disk = disk();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[test]
fn a_record_and_kept_keys_read_back_as_the_publication_that_was_written() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    let PublicationState::Interrupted(read) = disk.profile.publication_state().unwrap() else {
        panic!("a record with kept keys is an interrupted publication");
    };

    assert_eq!(*read, pending);
    assert_eq!(read.node_peer_id(), NODE);
    assert_eq!(read.node_address(), ADDRESS);
}

#[test]
fn a_record_that_was_read_re_encodes_to_the_identical_stored_bytes() {
    // Canonical form: one publication has one stored encoding, so the record
    // the SDK reads is exactly the record it wrote.
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();
    let stored = disk.profile.database.get(RECORD_NAME).unwrap().unwrap();

    let PublicationState::Interrupted(read) = disk.profile.publication_state().unwrap() else {
        panic!("a record with kept keys is an interrupted publication");
    };

    assert_eq!(read.encode().unwrap(), *stored);
}

#[test]
fn a_record_without_kept_keys_is_fresh_because_nothing_was_sent() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[test]
fn kept_keys_without_a_record_are_a_published_bundle() {
    let disk = disk();
    let (_pending, private) = publication(&disk.profile);
    disk.profile.keep_private_prekeys(&private).unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
}

#[test]
fn finishing_deletes_the_record_and_the_keys_stay() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    disk.profile.finish_publication(FINISHED_AT).unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
    assert_eq!(
        disk.profile.held_one_time_prekey_ids().unwrap().len(),
        2,
        "the private keys are kept for the published prekeys"
    );
}

/// Every length at which a valid record can be cut short: all of them but its
/// own.
fn every_truncation(valid: &[u8]) -> Vec<usize> {
    (1..valid.len()).collect()
}

/// The cut points a test that goes through the database tries: every length up
/// to the end of the record's own fields, the lengths around the end of the
/// bundle, the last length below the whole record, and one length in every
/// [`SAMPLE_STRIDE`] of the rest (cutting at every byte ran for minutes on a
/// loaded host). The decoder is tried at every length elsewhere.
fn sampled_truncations(valid: &[u8]) -> Vec<usize> {
    /// A prime, so the sampled lengths do not line up with the fields.
    const SAMPLE_STRIDE: usize = 97;
    let bundle_length_at = 2 + NODE.len() + 2 + ADDRESS.len();
    let bundle_at = bundle_length_at + 4;
    let bundle_length = u32::from_be_bytes(
        valid[bundle_length_at..bundle_at]
            .try_into()
            .expect("four bytes"),
    );
    let bundle_end = bundle_at + usize::try_from(bundle_length).unwrap();
    let mut lengths: Vec<usize> = (1..=bundle_at).collect();
    lengths.extend(bundle_end.saturating_sub(2)..=bundle_end + 2);
    lengths.extend((bundle_at..valid.len()).step_by(SAMPLE_STRIDE));
    lengths.push(valid.len() - 1);
    lengths.retain(|length| *length < valid.len());
    lengths.sort_unstable();
    lengths.dedup();
    lengths
}

/// The record with every shape of damage a reader must refuse, cut short at each
/// of `truncations`.
fn damaged_records(valid: &[u8], truncations: &[usize]) -> Vec<(&'static str, Vec<u8>)> {
    let mut records = vec![("empty", Vec::new())];
    for &length in truncations {
        records.push(("truncated", valid[..length].to_vec()));
    }
    let mut trailing = valid.to_vec();
    trailing.push(0);
    records.push(("a byte after the batch", trailing));
    let mut format = valid.to_vec();
    format[0] = 2;
    records.push(("another format byte", format));
    // A well-formed record in every other field: the peer id is cut out, so the
    // lengths that follow line up and only the empty peer id is wrong.
    let mut no_peer = valid.to_vec();
    no_peer[1] = 0;
    no_peer.drain(2..2 + NODE.len());
    records.push(("an empty peer id", no_peer));
    records.push(("garbage", vec![0xAB; 64]));
    let address_at = 2 + NODE.len();
    let mut no_address = valid.to_vec();
    no_address[address_at..address_at + 2].copy_from_slice(&0_u16.to_be_bytes());
    records.push(("an empty address", no_address));
    let mut huge_address = valid.to_vec();
    let too_long = u16::try_from(MAX_NODE_ADDRESS_TEXT_BYTES + 1).unwrap();
    huge_address[address_at..address_at + 2].copy_from_slice(&too_long.to_be_bytes());
    records.push(("an address over the cap", huge_address));
    let mut not_text = valid.to_vec();
    not_text[address_at + 2] = 0xFF;
    records.push(("an address that is not UTF-8", not_text));
    records
}

#[test]
fn an_address_over_the_cap_is_not_written_and_one_at_the_cap_is() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let (bundle, batch) = pending.into_messages();
    let at_cap = PendingPublication::new(
        NODE.to_vec(),
        "a".repeat(MAX_NODE_ADDRESS_TEXT_BYTES),
        bundle.clone(),
        batch.clone(),
    );
    let over_cap = PendingPublication::new(
        NODE.to_vec(),
        "a".repeat(MAX_NODE_ADDRESS_TEXT_BYTES + 1),
        bundle.clone(),
        batch.clone(),
    );
    let empty = PendingPublication::new(NODE.to_vec(), String::new(), bundle, batch);

    assert!(disk.profile.keep_pending_publication(&at_cap).is_ok());
    for refused in [over_cap, empty] {
        assert!(matches!(
            disk.profile.keep_pending_publication(&refused),
            Err(ProfileError::StoredRecordMalformed(
                StoredRecord::PendingPublication
            ))
        ));
    }
}

#[test]
fn a_publication_for_a_peer_id_of_no_bytes_or_256_bytes_is_not_written() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let (bundle, batch) = pending.into_messages();

    for length in [0, 256] {
        let refused = PendingPublication::new(
            vec![1; length],
            ADDRESS.to_owned(),
            bundle.clone(),
            batch.clone(),
        );
        assert!(
            matches!(
                disk.profile.keep_pending_publication(&refused),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::PendingPublication
                ))
            ),
            "{length} bytes"
        );
        assert!(
            disk.profile.database.get(RECORD_NAME).unwrap().is_none(),
            "{length} bytes"
        );
    }
}

/// The reader of a record refuses a record cut at any byte, as the structure
/// parse or the canonical-form gate: no database and no key is involved, so
/// every length is tried (the test through the database tries a sample).
#[test]
fn every_truncation_of_a_record_is_refused_by_the_decoder() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();
    assert!(PendingPublication::decode(&valid).is_ok(), "the control");

    for length in every_truncation(&valid) {
        assert!(
            matches!(
                PendingPublication::decode(&valid[..length]),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::PendingPublication
                ))
            ),
            "a record cut at {length} of {} bytes",
            valid.len()
        );
    }
}

/// A record of the layout of [`PendingPublication::encode`] with a bundle of
/// 500 bytes and a batch of 1500, all zero: only the lengths matter to the
/// sample, so no profile and no key is made.
fn record_of_known_lengths() -> Vec<u8> {
    let mut record = vec![FORMAT, u8::try_from(NODE.len()).unwrap()];
    record.extend_from_slice(NODE);
    record.extend_from_slice(&u16::try_from(ADDRESS.len()).unwrap().to_be_bytes());
    record.extend_from_slice(ADDRESS.as_bytes());
    record.extend_from_slice(&500_u32.to_be_bytes());
    record.extend_from_slice(&[0; 500 + 1500]);
    record
}

#[test]
fn a_sample_of_truncations_keeps_the_edges_of_the_fields_and_is_much_smaller_than_every_length() {
    let valid = record_of_known_lengths();
    let bundle_at = 2 + NODE.len() + 2 + ADDRESS.len() + 4;

    let sampled = sampled_truncations(&valid);

    assert!(
        sampled
            .iter()
            .all(|length| (1..valid.len()).contains(length)),
        "never the whole record, never empty"
    );
    assert!(sampled.contains(&(valid.len() - 1)), "one byte short");
    for edge in [1, 2, 2 + NODE.len(), bundle_at - 1, bundle_at] {
        assert!(sampled.contains(&edge), "the field edge at {edge}");
    }
    for around_the_bundle_end in bundle_at + 500 - 2..=bundle_at + 500 + 2 {
        assert!(sampled.contains(&around_the_bundle_end));
    }
    assert!(
        sampled.len() * 4 < every_truncation(&valid).len(),
        "a sample, not every length: {} of {}",
        sampled.len(),
        valid.len()
    );
}

/// The state read from the database refuses every shape of damage whatever the
/// keys, and never takes it for "no record". The truncations are a sample of the
/// lengths ([`sampled_truncations`]); the decoder has every one of them in
/// `every_truncation_of_a_record_is_refused_by_the_decoder`.
#[test]
fn a_damaged_record_is_refused_whatever_the_keys_and_is_never_read_as_no_record() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();
    let truncations = sampled_truncations(&valid);

    for (shape, record) in damaged_records(&valid, &truncations) {
        disk.profile.database.put(RECORD_NAME, &record).unwrap();
        assert!(
            matches!(
                disk.profile.publication_state(),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::PendingPublication
                ))
            ),
            "{shape}: refused before any key is kept"
        );
    }

    disk.profile.keep_private_prekeys(&private).unwrap();
    for (shape, record) in damaged_records(&valid, &truncations) {
        disk.profile.database.put(RECORD_NAME, &record).unwrap();
        assert!(
            matches!(
                disk.profile.publication_state(),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::PendingPublication
                ))
            ),
            "{shape}: refused with the keys kept"
        );
    }
}

#[test]
fn the_record_is_exactly_its_public_messages_and_holds_no_other_byte() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();

    // Every field of the record, by name and type: a field added to it stops
    // this test from compiling, and a byte added to its encoding fails the
    // comparison below. The private halves are not among them.
    let PendingPublication {
        node_peer_id,
        node_address,
        bundle,
        batch,
    } = pending;
    let (node_peer_id, node_address, bundle, batch): (Vec<u8>, String, DeviceBundle, PrekeyBatch) =
        (node_peer_id, node_address, bundle, batch);
    let mut expected = vec![FORMAT, u8::try_from(node_peer_id.len()).unwrap()];
    expected.extend_from_slice(&node_peer_id);
    expected.extend_from_slice(&u16::try_from(node_address.len()).unwrap().to_be_bytes());
    expected.extend_from_slice(node_address.as_bytes());
    let bundle = bundle.encode().unwrap();
    expected.extend_from_slice(&u32::try_from(bundle.len()).unwrap().to_be_bytes());
    expected.extend_from_slice(&bundle);
    expected.extend_from_slice(&batch.encode().unwrap());

    let stored = disk.profile.database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(stored.as_slice(), expected.as_slice());
}

/// The keys half of `keep_publication` fails after the record half: the
/// store refuses a second set while one is held. The record stays written and
/// the held set is not touched; a record with no keys reads as fresh
/// (`a_record_without_kept_keys_is_fresh_because_nothing_was_sent`).
#[test]
fn a_set_that_cannot_be_kept_leaves_the_record_written_first() {
    let disk = disk();
    let (_, earlier) = publication(&disk.profile);
    disk.profile.keep_private_prekeys(&earlier).unwrap();
    let held = disk.profile.held_one_time_prekey_ids().unwrap();
    let (pending, private) = publication(&disk.profile);

    let kept = disk
        .profile
        .keep_publication::<ProfileError>(&pending, &private);

    assert!(matches!(
        kept,
        Err(ProfileError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
    ));
    assert_eq!(
        disk.profile.stored_publication_record().unwrap(),
        Some(pending.encode().unwrap()),
        "the record was written first"
    );
    assert_eq!(disk.profile.held_one_time_prekey_ids().unwrap(), held);
}

// The two layers of `decode`, each on its own. `decode` refuses a record when
// either layer does, so a test through `decode` cannot tell which layer fired
// (each layer must be shown to fire without the other covering for it).

/// A record that is well formed in every field but the one under test: the
/// address field is replaced by `address`, and its length field follows.
fn record_with_address(valid: &[u8], address: &[u8]) -> Vec<u8> {
    let address_at = 2 + NODE.len();
    let old_len = usize::from(u16::from_be_bytes([
        valid[address_at],
        valid[address_at + 1],
    ]));
    let mut record = valid[..address_at].to_vec();
    record.extend_from_slice(&u16::try_from(address.len()).unwrap().to_be_bytes());
    record.extend_from_slice(address);
    record.extend_from_slice(&valid[address_at + 2 + old_len..]);
    record
}

#[test]
fn the_parser_reads_the_valid_encoding_back_as_the_publication_that_was_written() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();

    assert_eq!(PendingPublication::parse(&valid).unwrap(), pending);
}

/// A stored record whose format byte, peer id or address is not one the
/// writer makes is refused as malformed.
#[test]
fn the_parser_refuses_a_record_the_writer_does_not_make() {
    type Damage = fn(Vec<u8>) -> Vec<u8>;
    let cases: [(&str, Damage); 3] = [
        (
            "the_parser_refuses_a_format_byte_other_than_the_current_one",
            |mut record| {
                record[0] = FORMAT + 1;
                record
            },
        ),
        (
            // The peer id is cut out, so every length that follows still lines
            // up and only the empty peer id is wrong.
            "the_parser_refuses_an_empty_peer_id",
            |mut record| {
                record[1] = 0;
                record.drain(2..2 + NODE.len());
                record
            },
        ),
        ("the_parser_refuses_an_address_of_length_zero", |record| {
            record_with_address(&record, b"")
        }),
    ];
    for (case, damage) in cases {
        let disk = disk();
        let (pending, _private) = publication(&disk.profile);
        let record = damage(pending.encode().unwrap());

        assert!(
            matches!(
                PendingPublication::parse(&record),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::PendingPublication
                ))
            ),
            "{case}"
        );
    }
}

#[test]
fn the_parser_refuses_an_address_one_byte_over_the_cap_and_reads_one_at_the_cap() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();
    let at_cap = record_with_address(&valid, "a".repeat(MAX_NODE_ADDRESS_TEXT_BYTES).as_bytes());
    let over_cap = record_with_address(
        &valid,
        "a".repeat(MAX_NODE_ADDRESS_TEXT_BYTES + 1).as_bytes(),
    );

    assert!(PendingPublication::parse(&at_cap).is_ok());
    assert!(matches!(
        PendingPublication::parse(&over_cap),
        Err(ProfileError::StoredRecordMalformed(
            StoredRecord::PendingPublication
        ))
    ));
}

#[test]
fn the_canonical_gate_accepts_the_exact_encoding() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();

    assert!(PendingPublication::require_canonical(&pending, &valid).is_ok());
}

#[test]
fn the_canonical_gate_refuses_the_valid_encoding_with_one_trailing_byte() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let mut record = pending.encode().unwrap();
    record.push(0);

    assert!(matches!(
        PendingPublication::require_canonical(&pending, &record),
        Err(ProfileError::StoredRecordMalformed(
            StoredRecord::PendingPublication
        ))
    ));
}

#[test]
fn the_canonical_gate_refuses_the_encoding_of_another_publication() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let (bundle, batch) = pending.clone().into_messages();
    let other = PendingPublication::new(
        NODE.to_vec(),
        "/ip4/127.0.0.1/tcp/4002/p2p/a-node-peer-id".to_owned(),
        bundle,
        batch,
    );
    let other_record = other.encode().unwrap();

    assert!(matches!(
        PendingPublication::require_canonical(&pending, &other_record),
        Err(ProfileError::StoredRecordMalformed(
            StoredRecord::PendingPublication
        ))
    ));
}

pub(super) fn ids_of(publication: &PendingPublication) -> Vec<u32> {
    let mut ids: Vec<u32> = publication
        .batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    ids.sort_unstable();
    ids
}

/// The sealed set of private prekeys that `profile` holds.
pub(super) fn held_now(profile: &Profile) -> pigeon_store::private_prekeys::HeldPrekeys {
    profile
        .vault
        .sealed_prekeys(
            &profile.database,
            profile.signer().registration_id(),
            profile.device_id().to_crypto(),
        )
        .unwrap()
        .unwrap()
}

pub(super) const fn floor(bundle_version: u64, batch_sequence: u64) -> SignedFloor {
    SignedFloor {
        bundle_version,
        batch_sequence,
    }
}
