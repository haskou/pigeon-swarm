// SPDX-License-Identifier: AGPL-3.0-only
//! Row W10 for the fan-out records: the entries `Profile::mark_fanout_done`
//! keeps are exactly the networks the gate's `Profile::grantable_networks`
//! names, the networks the fan-out sends for (PS-1417). The own mailbox of a
//! network is in, never made, or removed after its entry was recorded; the
//! correspondent lists a network or not.

use pigeon_proto::identity_records::NetworkId;
use pigeon_store::grant_fanout::{DoneEntry, FanoutRecord};

use super::{ALICE_SEED, Owner};
use crate::profile::devices::own_observation::tests::add_own_mailbox;

/// The own mailbox and the correspondent's listing of each network the test
/// walks through.
const IN_AND_LISTED: &[u8] = b"in-and-listed";
const IN_NOT_LISTED: &[u8] = b"in-not-listed";
const REMOVED_LISTED: &[u8] = b"removed-listed";
const NEVER_MADE_LISTED: &[u8] = b"never-made-listed";

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

/// Makes the own mailbox of `name` and returns the names of the records it
/// stored, so a test can remove it again.
fn add_recorded_own_mailbox(owner: &Owner, name: &[u8]) -> Vec<String> {
    let database = &owner.profile.database;
    let before = database.names_with_prefix("").unwrap();
    add_own_mailbox(&owner.profile, name);
    let made: Vec<String> = database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .filter(|stored| !before.contains(stored))
        .collect();
    assert_ne!(made, Vec::<String>::new());
    made
}

#[test]
fn mark_fanout_done_keeps_exactly_the_networks_the_fan_out_sends_for() {
    let owner = Owner::new();
    let listed = [
        IN_AND_LISTED.to_vec(),
        REMOVED_LISTED.to_vec(),
        NEVER_MADE_LISTED.to_vec(),
    ];
    let peer = owner.contact_listing(ALICE_SEED, &listed);
    let universe = [
        IN_AND_LISTED,
        IN_NOT_LISTED,
        REMOVED_LISTED,
        NEVER_MADE_LISTED,
    ];
    add_own_mailbox(&owner.profile, IN_AND_LISTED);
    add_own_mailbox(&owner.profile, IN_NOT_LISTED);
    // The mailbox that goes away after its entry was recorded: the first mark
    // below records it, the removal comes before the last mark.
    let removable = add_recorded_own_mailbox(&owner, REMOVED_LISTED);
    owner.profile.plant_fanout(peer.as_bytes()).unwrap();
    let contact = owner.profile.read_contact(&peer).unwrap().unwrap().contact;
    let key_hash = contact
        .device_list()
        .devices()
        .active()
        .iter()
        .map(|(_, key)| key.device_address_hash())
        .next()
        .expect("one active device");
    let mut record: FanoutRecord = owner.profile.pending_fanouts().unwrap().records.remove(0);

    record = owner
        .profile
        .mark_fanout_done(
            &record,
            DoneEntry::new(key_hash, network(REMOVED_LISTED)),
            &contact,
        )
        .unwrap();
    assert!(record.is_done(&key_hash, &network(REMOVED_LISTED)));
    for stored in removable {
        owner.profile.database.delete(&stored).unwrap();
    }
    assert!(
        !owner
            .profile
            .grantable_networks(&listed.map(|name| network(&name)))
            .unwrap()
            .contains(&network(REMOVED_LISTED))
    );
    for name in universe {
        record = owner
            .profile
            .mark_fanout_done(&record, DoneEntry::new(key_hash, network(name)), &contact)
            .unwrap();
    }

    // A device the list no longer has active is dropped on a network the fan-out
    // still sends for: the network rule never keeps what the device rule drops.
    let gone = [0xEE; 32];
    record = owner
        .profile
        .mark_fanout_done(
            &record,
            DoneEntry::new(gone, network(IN_AND_LISTED)),
            &contact,
        )
        .unwrap();
    assert!(!record.is_done(&gone, &network(IN_AND_LISTED)));

    let grantable = owner
        .profile
        .grantable_networks(contact.identity_doc().network_ids())
        .unwrap();
    assert_eq!(grantable, vec![network(IN_AND_LISTED)]);
    for name in universe {
        assert_eq!(
            record.is_done(&key_hash, &network(name)),
            grantable.contains(&network(name)),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
}
