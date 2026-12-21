// SPDX-License-Identifier: AGPL-3.0-only
//! `HeldAdmission::of_invitation`: the held entries are those of the invitation that name the
//! node it lists as the issuer, in its order, and no other.

use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::invitation::{Invitation, InvitationEntry};
use pigeon_proto::mailbox_v1::AdmissionTokenBytes;

use super::tests::{ISSUER_KEY, OTHER_KEY, TOKEN_A, entry, peer_id, tcp4, token};
use super::{HeldAdmission, NAME_PREFIX, discard_expired, keep_in, load, record_name};
use crate::database::RawRecords;
use crate::error::{MailboxError, StoreError};
use crate::test_fixture::Profile;

/// The entry `tcp4(last, key)` as the invitation reader holds it.
fn node_entry(last: u8, key: u8) -> InvitationEntry {
    entry(&tcp4(last, key))
}

fn invitation(issuer_index: Option<usize>, entries: Vec<InvitationEntry>) -> Invitation {
    let token = issuer_index.map(|index| (AdmissionTokenBytes::from_array(&[7; 32]), index));
    Invitation::new(1_800_000_000_000, token, entries).unwrap()
}

#[test]
fn only_the_entries_of_the_issuer_are_held() {
    let entries = vec![
        node_entry(1, ISSUER_KEY),
        node_entry(2, OTHER_KEY),
        node_entry(3, ISSUER_KEY),
    ];
    let held = HeldAdmission::of_invitation(&invitation(Some(0), entries), token(TOKEN_A)).unwrap();

    assert_eq!(held.issuer(), peer_id(ISSUER_KEY));
    let kept: Vec<&[u8]> = held.entries().iter().map(AsRef::as_ref).collect();
    assert_eq!(
        kept,
        [
            node_entry(1, ISSUER_KEY).as_ref(),
            node_entry(3, ISSUER_KEY).as_ref()
        ],
        "the entry of the other node is left out, the order stays"
    );
}

#[test]
fn an_invitation_that_names_no_issuer_is_refused() {
    let entries = vec![node_entry(1, ISSUER_KEY), node_entry(2, OTHER_KEY)];

    let error = HeldAdmission::of_invitation(&invitation(None, entries), token(TOKEN_A))
        .err()
        .unwrap();

    assert!(matches!(
        error,
        StoreError::Mailbox(MailboxError::AdmissionTokenMalformed)
    ));
}

fn held(expires_at_ms: u64) -> HeldAdmission {
    HeldAdmission::new(
        expires_at_ms,
        token(TOKEN_A),
        vec![node_entry(1, ISSUER_KEY)],
    )
    .unwrap()
}

fn names(profile: &Profile) -> Vec<String> {
    let mut names = profile.database.names_with_prefix(NAME_PREFIX).unwrap();
    names.sort();
    names
}

#[test]
fn the_sweep_also_deletes_a_record_that_does_not_read_and_keeps_a_valid_one() {
    let profile = Profile::new();
    let network = NetworkId::new(b"public".to_vec()).unwrap();
    let valid = held(2_000);
    let name = record_name(&network, valid.issuer());
    profile
        .database
        .transaction(|transaction| keep_in(transaction, &network, &valid))
        .unwrap();
    let good: Vec<u8> = profile.database.get(&name).unwrap().unwrap().to_vec();
    let other_issuer = peer_id(OTHER_KEY);
    let planted = [
        // The format byte is not the one this module writes.
        (format!("{NAME_PREFIX}bad-format"), {
            let mut bytes = good.clone();
            bytes[0] ^= 0xff;
            bytes
        }),
        // Cut short.
        (
            format!("{NAME_PREFIX}truncated"),
            good[..good.len() - 1].to_vec(),
        ),
        // Valid, under the name of another node.
        (record_name(&network, &other_issuer), good.clone()),
    ];
    profile
        .database
        .transaction(|transaction| {
            for (planted_name, bytes) in &planted {
                RawRecords::put(transaction, planted_name, bytes)?;
            }
            Ok::<(), StoreError>(())
        })
        .unwrap();
    assert_eq!(names(&profile).len(), 4);

    assert_eq!(discard_expired(&profile.database, 1_000).unwrap(), 3);

    assert_eq!(names(&profile), [name]);
    assert!(
        load(&profile.database, &network, valid.issuer())
            .unwrap()
            .is_some()
    );
}
