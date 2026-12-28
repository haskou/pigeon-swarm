// SPDX-License-Identifier: AGPL-3.0-only
//! Row W10 for the fan-out records: the entries `Profile::mark_fanout_done`
//! keeps are exactly the networks the gate's `Profile::grantable_networks`
//! names, the networks the fan-out sends for (spec section 3.8.10). The own mailbox of a
//! network is in, never made, or removed after its entry was recorded; the
//! correspondent lists a network or not.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::RemoteDevice, write_grant::WriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::grant_fanout::FanoutRecord;

use super::{ALICE_SEED, Owner};
use crate::test_network::network;
use crate::test_support::seed::pq_key_of;
use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{UseOfNetwork, directory::address::GrantSender, test_mailboxes::add_own_mailbox},
};

/// The own mailbox and the correspondent's listing of each network the test
/// walks through.
const IN_AND_LISTED: &[u8] = b"in-and-listed";
const IN_NOT_LISTED: &[u8] = b"in-not-listed";
const REMOVED_LISTED: &[u8] = b"removed-listed";
const NEVER_MADE_LISTED: &[u8] = b"never-made-listed";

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
        .device_list_crypto()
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
            key_hash,
            &owner.profile.use_for_tests(REMOVED_LISTED),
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
    for name in [IN_AND_LISTED, IN_NOT_LISTED] {
        let used = owner.profile.use_for_tests(name);
        record = owner
            .profile
            .mark_fanout_done(&record, key_hash, &used, &contact)
            .unwrap();
    }
    // A network this device does not use now takes no entry.
    for name in [REMOVED_LISTED, NEVER_MADE_LISTED] {
        let used = UseOfNetwork::not_asked_for_tests(name);
        let refused = owner
            .profile
            .mark_fanout_done(&record, key_hash, &used, &contact);
        assert!(
            matches!(refused, Err(SdkError::NetworkNotInUse)),
            "{refused:?}"
        );
    }

    // A device the list no longer has active is dropped on a network the fan-out
    // still sends for: the network rule never keeps what the device rule drops.
    let gone = [0xEE; 32];
    record = owner
        .profile
        .mark_fanout_done(
            &record,
            gone,
            &owner.profile.use_for_tests(IN_AND_LISTED),
            &contact,
        )
        .unwrap();
    assert!(!record.is_done(&gone, &network(IN_AND_LISTED)));

    let grantable = owner
        .profile
        .grantable_networks(contact.identity_doc_crypto().network_ids())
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

/// The network the fan-out tests of `fanout_outstanding` hold grants in.
const GRANTED: &[u8] = b"granted";

/// An owner with an own mailbox in each of `own`, a contact of one active device
/// that lists `listed`, and the empty fan-out record of that contact.
struct Outstanding {
    owner: Owner,
    peer: AccountId,
}

impl Outstanding {
    fn new(listed: &[&[u8]], own: &[&[u8]]) -> Self {
        let owner = Owner::new();
        let listed: Vec<Vec<u8>> = listed.iter().map(|name| name.to_vec()).collect();
        let peer = owner.contact_listing(ALICE_SEED, &listed);
        for name in own {
            add_own_mailbox(&owner.profile, name);
        }
        owner.profile.plant_fanout(peer.as_bytes()).unwrap();
        Self { owner, peer }
    }

    fn contact(&self) -> StoredContact {
        self.owner
            .profile
            .read_contact(&self.peer)
            .unwrap()
            .unwrap()
            .contact
    }

    fn device_key(&self) -> DeviceAuthPublicKey {
        let contact = self.contact();
        let (_, key) = contact.device_list_crypto().devices().active().remove(0);
        key
    }

    fn device(&self) -> RemoteDevice {
        let contact = self.contact();
        let (device_id, _) = contact.device_list_crypto().devices().active().remove(0);
        contact
            .device_list_crypto()
            .active_device(device_id)
            .unwrap()
    }

    fn record(&self) -> FanoutRecord {
        self.owner
            .profile
            .pending_fanouts()
            .unwrap()
            .records
            .remove(0)
    }

    /// The networks with a message left to send, by name.
    fn outstanding(&self) -> Result<Vec<NetworkId>, SdkError> {
        self.owner
            .profile
            .fanout_outstanding(&self.record(), &self.contact())
    }

    /// The contact's device gave this device a grant in `network` at `version`
    /// (the shape the carried grants of a linking take).
    fn hold(&self, network: &[u8], version: u64) {
        self.hold_from(&self.device_key(), network, version);
    }

    /// As [`Outstanding::hold`], from the device that holds `key`.
    fn hold_from(&self, key: &DeviceAuthPublicKey, network: &[u8], version: u64) {
        let mut record = vec![1, u8::try_from(network.len()).unwrap()];
        record.extend_from_slice(network);
        record.extend_from_slice(&[7_u8; 32]);
        record.extend_from_slice(&[9_u8; 32]);
        record.extend_from_slice(&version.to_be_bytes());
        crate::grant_node::append_node_for_tests(&mut record, 1);
        let grant = WriteGrant::parse(&record).unwrap();
        self.owner
            .profile
            .store_linked_device_grants(
                &GrantSender::of_device(&self.peer, &SdkDeviceAuthPublicKey::from_crypto(*key)),
                &[grant],
                key,
            )
            .unwrap();
    }
}

#[test]
fn a_held_grant_of_a_device_not_done_is_outstanding() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    scene.hold(GRANTED, 1);
    assert_eq!(scene.outstanding().unwrap(), vec![network(GRANTED)]);
}

#[test]
fn a_device_with_no_held_grant_is_outstanding() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    assert_eq!(scene.outstanding().unwrap(), vec![network(GRANTED)]);
}

#[test]
fn a_held_grant_that_is_done_is_not_outstanding() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    scene.hold(GRANTED, 1);
    let key_hash = scene.device_key().device_address_hash();
    let done = scene
        .owner
        .profile
        .mark_fanout_done(
            &scene.record(),
            key_hash,
            &scene.owner.profile.use_for_tests(GRANTED),
            &scene.contact(),
        )
        .unwrap();
    assert!(done.is_done(&key_hash, &network(GRANTED)));
    let profile = &scene.owner.profile;
    assert_eq!(
        profile.fanout_outstanding(&done, &scene.contact()).unwrap(),
        Vec::new()
    );
}

#[test]
fn a_device_done_in_one_network_is_outstanding_in_the_other_only() {
    let both: [&[u8]; 2] = [GRANTED, b"other"];
    let scene = Outstanding::new(&both, &both);
    scene.hold(GRANTED, 1);
    scene.hold(b"other", 1);
    assert_eq!(scene.outstanding().unwrap().len(), 2);
    let device = scene.device_key().device_address_hash();

    let profile = &scene.owner.profile;
    let used = profile.use_for_tests(GRANTED);
    profile
        .mark_fanout_done(&scene.record(), device, &used, &scene.contact())
        .unwrap();

    assert_eq!(scene.outstanding().unwrap(), vec![network(b"other")]);
}

#[test]
fn a_grant_replaced_by_a_higher_version_is_still_outstanding() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    scene.hold(GRANTED, 1);
    scene.hold(GRANTED, 2);
    assert_eq!(scene.outstanding().unwrap(), vec![network(GRANTED)]);
}

#[test]
fn a_grant_whose_key_does_not_open_is_outstanding_and_no_key_is_opened() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    scene
        .owner
        .profile
        .damage_the_grant_stored_by(|| scene.hold(GRANTED, 1));
    // The send path, which needs the key, cannot open it.
    assert!(matches!(
        scene
            .owner
            .profile
            .held_grant(&scene.device(), &network(GRANTED)),
        Err(SdkError::Store(_))
    ));

    assert_eq!(scene.outstanding().unwrap(), vec![network(GRANTED)]);
}

#[test]
fn a_network_the_correspondent_does_not_list_is_not_outstanding() {
    let scene = Outstanding::new(&[b"other"], &[GRANTED]);
    scene.hold(GRANTED, 1);
    assert_eq!(scene.outstanding().unwrap(), Vec::new());
}

#[test]
fn a_network_without_an_own_mailbox_is_not_outstanding() {
    let scene = Outstanding::new(&[GRANTED], &[]);
    scene.hold(GRANTED, 1);
    assert_eq!(scene.outstanding().unwrap(), Vec::new());
}

#[test]
fn a_listed_device_is_outstanding_when_the_grant_held_is_of_another_key() {
    let scene = Outstanding::new(&[GRANTED], &[GRANTED]);
    let unknown = pigeon_crypto::mothers::device_auth_public_key();
    scene.hold_from(&unknown, GRANTED, 1);
    assert_eq!(scene.outstanding().unwrap(), vec![network(GRANTED)]);
}

#[test]
fn mark_sibling_told_keeps_only_the_other_devices_in_the_networks_of_an_own_mailbox() {
    let owner = Owner::new();
    add_own_mailbox(&owner.profile, IN_AND_LISTED);
    let own = owner.profile.account_id().as_bytes();
    owner.profile.plant_fanout(own).unwrap();
    let record = owner.profile.pending_fanouts().unwrap().records.remove(0);
    let (sibling, gone) = ([1; 32], [2; 32]);
    let mark = |record: &FanoutRecord, key: [u8; 32], used: &UseOfNetwork| {
        owner
            .profile
            .mark_sibling_told(record, key, used, &[sibling])
    };
    let used = owner.profile.use_for_tests(IN_AND_LISTED);

    let record = mark(&record, sibling, &used).unwrap();
    let record = mark(&record, gone, &used).unwrap();
    let never_made = UseOfNetwork::not_asked_for_tests(NEVER_MADE_LISTED);
    let refused = mark(&record, sibling, &never_made);

    assert!(record.is_done(&sibling, &network(IN_AND_LISTED)));
    assert!(!record.is_done(&gone, &network(IN_AND_LISTED)));
    assert!(
        matches!(refused, Err(SdkError::NetworkNotInUse)),
        "{refused:?}"
    );
}

/// The bytes of a fan-out record of `peer` with `done` told in `network`.
fn record_bytes(peer: &AccountId, done: &[[u8; 32]], network: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(peer.as_bytes());
    bytes.extend_from_slice(&u16::try_from(done.len()).unwrap().to_be_bytes());
    for hash in done {
        bytes.extend_from_slice(hash);
        bytes.push(u8::try_from(network.len()).unwrap());
        bytes.extend_from_slice(network);
    }
    bytes
}

/// Who may be written down as still to be told, when an answer to its message did not go out.
#[test]
fn only_an_active_device_of_an_accepted_contact_without_a_mark_is_armed() {
    enum Case {
        Accepted,
        Verified,
        NotAccepted,
        NotHeld,
        Changed { verified: bool },
        TrustUnreadable,
        AnotherKey,
    }
    let cases = [
        ("an accepted contact", Case::Accepted, true),
        ("a verified contact", Case::Verified, true),
        (
            "a stranger whose records are held",
            Case::NotAccepted,
            false,
        ),
        ("a stranger", Case::NotHeld, false),
        ("marked changed", Case::Changed { verified: false }, false),
        (
            "verified, marked changed",
            Case::Changed { verified: true },
            false,
        ),
        ("a damaged mark", Case::TrustUnreadable, false),
        ("a device the list does not hold", Case::AnotherKey, false),
    ];
    for (name, case, is_armed) in cases {
        let owner = Owner::new();
        add_own_mailbox(&owner.profile, GRANTED);
        let (peer, mut device) = the_device_of(&owner);
        let is_accepted = !matches!(case, Case::NotAccepted | Case::NotHeld);
        if is_accepted {
            owner.profile.add_correspondent_crypto(&peer).unwrap();
        }
        let mark = |verified, key| {
            owner
                .profile
                .set_trust_state_for_tests(&peer, verified, key, None);
        };
        match case {
            Case::Accepted | Case::NotAccepted => {}
            Case::Verified => mark(true, None),
            Case::Changed { verified } => mark(verified, Some(&pq_key_of(super::OWNER_SEED))),
            Case::TrustUnreadable => owner.profile.damage_trust_record_for_tests(&peer),
            // The device of an account that this profile holds nothing of.
            Case::NotHeld => device = the_device_with(&Owner::new(), super::BOB_SEED).1,
            // The key at the id is another one, as after a list that revoked the sender and gave
            // its id to a new device.
            Case::AnotherKey => device = the_device_of(&Owner::new()).1,
        }

        let armed = owner
            .profile
            .rearm_device(&device, &owner.profile.use_for_tests(GRANTED));

        assert_eq!(matches!(armed, Ok(true)), is_armed, "{name}: {armed:?}");
        let stored = owner.profile.stored_fanout(device.account_id().as_bytes());
        let expected = is_armed.then(|| record_bytes(&peer, &[], GRANTED));
        assert_eq!(stored.unwrap(), expected, "{name}");
    }
}

/// The account of Alice as a contact of `owner`, and its device.
fn the_device_of(owner: &Owner) -> (AccountId, RemoteDevice) {
    the_device_with(owner, ALICE_SEED)
}

/// As [`the_device_of`], for the account of `seed`.
fn the_device_with(owner: &Owner, seed: &[u8; 64]) -> (AccountId, RemoteDevice) {
    let peer = owner.contact_listing(seed, &[GRANTED.to_vec(), b"other".to_vec()]);
    let contact = owner.profile.read_contact(&peer).unwrap().unwrap().contact;
    let device = contact.active_holders().remove(0);
    (peer, device)
}

#[test]
fn arming_a_told_device_leaves_it_told_in_the_other_networks() {
    let owner = Owner::new();
    add_own_mailbox(&owner.profile, GRANTED);
    add_own_mailbox(&owner.profile, b"other");
    let (peer, device) = the_device_of(&owner);
    owner.profile.add_correspondent_crypto(&peer).unwrap();

    assert!(
        owner
            .profile
            .rearm_device(&device, &owner.profile.use_for_tests(GRANTED))
            .unwrap()
    );

    let told = [device.key().device_address_hash()];
    assert_eq!(
        owner.profile.stored_fanout(peer.as_bytes()).unwrap(),
        Some(record_bytes(&peer, &told, b"other"))
    );
}

#[test]
fn arming_one_device_of_a_contact_leaves_its_other_device_told_in_every_network() {
    let owner = Owner::new();
    add_own_mailbox(&owner.profile, GRANTED);
    add_own_mailbox(&owner.profile, b"other");
    let peer = owner.contact_of_two_devices(ALICE_SEED, &[GRANTED.to_vec(), b"other".to_vec()]);
    owner.profile.add_correspondent_crypto(&peer).unwrap();
    let contact = owner.profile.read_contact(&peer).unwrap().unwrap().contact;
    let [first, second] = contact.active_holders()[..] else {
        panic!("the list has two active devices");
    };

    let armed = owner
        .profile
        .rearm_device(&first, &owner.profile.use_for_tests(GRANTED));

    assert!(armed.unwrap());
    let record = owner.profile.pending_fanouts().unwrap().records.remove(0);
    let told = |device: &RemoteDevice, name| {
        record.is_done(&device.key().device_address_hash(), &network(name))
    };
    assert_eq!(
        (told(&first, GRANTED), told(&first, b"other")),
        (false, true)
    );
    assert_eq!(
        (told(&second, GRANTED), told(&second, b"other")),
        (true, true)
    );
    assert_eq!(record.account(), peer.as_bytes());
}

#[test]
fn a_grant_name_that_does_not_read_is_held_for_the_fan_out_and_an_error_for_the_reason_of_a_copy() {
    let owner = Owner::new();
    let contact = owner.contact(ALICE_SEED);
    let profile = &owner.profile;
    let (held, checked) = (
        || profile.holds_a_grant_or_unreadable_name_of(contact.as_bytes()),
        || profile.sweep_and_check_grants_of(&contact),
    );
    assert_eq!((held(), checked()), (Ok(false), Ok(false)));

    let account = pigeon_crypto::hex::encode(contact.as_bytes());
    profile.plant_grant_row(&format!("grant.v1.{account}.not a name"), &[0; 7]);

    assert_eq!(held(), Ok(true));
    assert!(matches!(checked(), Err(SdkError::Store(_))));
}
