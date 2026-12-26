// SPDX-License-Identifier: AGPL-3.0-only
//! What the reads of one open account cost and what they notice: the names of all contacts, the
//! first page and the page that a start reads check each signature once between them, and a record
//! that changed in the profile file after that check is checked again by each of the three.
//!
//! The reader is the one the owner thread serves the reads with, run here on the thread of the
//! test, because the counts of the signature checks and of the reads belong to a thread. The
//! profile is a real `SQLCipher` file, and every account, record and profile is really signed.

use std::sync::Arc;

use pigeon_crypto::{mothers, work_count};
use pigeon_platform::clock::SystemClock;
use pigeon_store::contacts::SignedRecord;

use super::{
    contact_list::{added, added_as, hold_profile, home_with, of},
    fixture::Home,
    net::{Net, Script},
};
use crate::{
    Messenger, Profile,
    closing::Closing,
    handle::{ContactListPageSize, local_read::Reader, shared::SharedConnector},
    identifiers::AccountId,
    profile::{
        directory::contact_rows::read_probe::{self, Reads},
        username::UsernameConfig,
    },
    test_profile_net::Peer,
};

type TestMessenger<'open> = Messenger<'open, SharedConnector<Net>>;
type TestReader<'open> = Reader<'open, 'open, SharedConnector<Net>>;

/// The messenger of the open `profile`. Its node is the double that no read of the list reaches.
fn messenger(profile: &Profile) -> TestMessenger<'_> {
    let connector = SharedConnector::new(Net(Script::new()), Closing::never());
    Messenger::new(connector, profile, Arc::new(SystemClock)).unwrap()
}

/// The three reads of an opening, in the order an application makes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// The names of all contacts.
    Names,
    /// The first page of the list.
    Page,
    /// The page that a start reads, after the first one.
    Start,
}

const OPENING: [Read; 3] = [Read::Names, Read::Page, Read::Start];

/// What a read showed: each contact with its display name, in the order of the bytes of the
/// accounts, and the count of the contacts that could not be read.
type Shown = (Vec<(AccountId, Option<String>)>, usize);

fn shown_by(reader: &mut TestReader<'_>, read: Read) -> Shown {
    let (rows, unreadable) = match read {
        Read::Names => {
            let names = reader.contact_names().unwrap();
            let unreadable = names.unreadable();
            (names.into_rows(), unreadable)
        }
        Read::Page | Read::Start => {
            let page = reader
                .contact_list(None, ContactListPageSize::default())
                .unwrap();
            let unreadable = page.unreadable();
            (page.into_rows(), unreadable)
        }
    };
    let mut shown: Vec<(AccountId, Option<String>)> = rows
        .iter()
        .map(|row| {
            let name = row.has_display_name().then(|| row.name().to_owned());
            (row.account_id(), name)
        })
        .collect();
    shown.sort_by_key(|(account, _)| *account.as_crypto().as_bytes());
    (shown, unreadable)
}

/// The signature checks, classical and post-quantum, and the reads of records that `run` made.
fn cost_of(run: impl FnOnce()) -> ((u32, u32), Reads) {
    work_count::reset();
    let _ = read_probe::take();
    run();
    let work = work_count::take();
    (
        (
            work.classical_signature_checks,
            work.post_quantum_signature_checks,
        ),
        read_probe::take(),
    )
}

/// The signature checks of a contact with a held profile: those of its two stored records, which
/// are counted here, and one of each kind for the profile.
fn checks_of_a_named_contact(profile: &Profile, peer: &Peer) -> (u32, u32) {
    let ((classical, post_quantum), _) = cost_of(|| {
        profile.contact_crypto(&peer.account_id()).unwrap().unwrap();
    });
    assert!(classical > 0 && post_quantum > 0);
    (classical + 1, post_quantum + 1)
}

/// A profile file with Bob and Carol, who have a held profile, and Dave, who has none.
fn three_contacts() -> (Home, [Peer; 3]) {
    let mut peers = None;
    let home = home_with(|profile| {
        peers = Some([
            added_as(profile, mothers::provisioning_b(), "Bob"),
            added_as(profile, mothers::provisioning_c(), "Carol"),
            added(profile, mothers::provisioning_d()),
        ]);
    });
    (home, peers.unwrap())
}

/// One read of each record of the three contacts.
const ONE_READ_OF_EACH: Reads = Reads {
    contact_records: 3,
    held_profiles: 3,
};

#[test]
fn one_opening_checks_each_signature_once_and_each_read_reads_each_record_once() {
    let (home, [bob, ..]) = three_contacts();
    let profile = home.open_here().unwrap();
    let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
    let (classical, post_quantum) = checks_of_a_named_contact(&profile, &bob);
    let mut reader = Reader::new(&messenger, &profile, &usernames, 0);

    let mut shown = Vec::new();
    let costs = OPENING.map(|read| cost_of(|| shown.push(shown_by(&mut reader, read))));

    assert_eq!(
        costs,
        [
            ((2 * classical, 2 * post_quantum), ONE_READ_OF_EACH),
            ((0, 0), ONE_READ_OF_EACH),
            ((0, 0), ONE_READ_OF_EACH),
        ],
        "Bob and Carol are checked by the names alone"
    );
    assert_eq!(shown[0].0.len(), 3);
    assert_eq!(shown[1], shown[0]);
    assert_eq!(shown[2], shown[0]);
}

#[test]
fn the_row_of_one_contact_uses_the_checks_of_the_list_and_reads_each_record_once() {
    let (home, [bob, ..]) = three_contacts();
    let profile = home.open_here().unwrap();
    let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
    let checks = checks_of_a_named_contact(&profile, &bob);
    let mut reader = Reader::new(&messenger, &profile, &usernames, 0);
    let one_read = Reads {
        contact_records: 1,
        held_profiles: 1,
    };
    let row = |reader: &TestReader<'_>| {
        cost_of(|| {
            let row = reader.contact_row(&of(&bob)).unwrap().unwrap();
            assert_eq!(row.name(), "Bob");
        })
    };

    assert_eq!(row(&reader), (checks, one_read), "nothing was checked yet");
    shown_by(&mut reader, Read::Names);
    assert_eq!(row(&reader), ((0, 0), one_read));
}

#[test]
fn the_checks_of_an_opening_go_with_its_reader() {
    let (home, _) = three_contacts();
    let profile = home.open_here().unwrap();
    let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
    let cost_of_an_opening = || {
        let mut reader = Reader::new(&messenger, &profile, &usernames, 0);
        cost_of(|| {
            shown_by(&mut reader, Read::Names);
        })
    };

    let first = cost_of_an_opening();

    assert_ne!(first.0, (0, 0));
    assert_eq!(cost_of_an_opening(), first, "the next opening checks again");
}

/// A change of the profile file under an open account, and what Bob shows after it.
struct Change {
    what: &'static str,
    make: fn(&Profile, &Peer),
    /// The display name of Bob, or `None` when he shows none.
    name: Option<&'static str>,
    /// Whether Bob keeps his row.
    listed: bool,
}

fn replace_profile(profile: &Profile, peer: &Peer, version: u64, bytes: Vec<u8>) {
    let held = profile.held_contact_profile(&peer.account_id()).unwrap();
    let new = SignedRecord::new(version, bytes).unwrap();
    profile
        .hold_contact_profile(&peer.account_id(), held.as_ref(), &new)
        .unwrap();
}

const CHANGES: [Change; 6] = [
    Change {
        what: "one bit of a signature in the contact record",
        make: |profile, bob| profile.break_stored_list_signature_for_tests(&bob.account_id()),
        name: None,
        listed: true,
    },
    Change {
        what: "a contact record that is no record",
        make: |profile, bob| profile.damage_contact_record_for_tests(&bob.account_id()),
        name: None,
        listed: false,
    },
    Change {
        what: "one bit of the signature of the profile",
        make: |profile, bob| {
            let mut bytes = bob.profile(2, "Bob", "");
            *bytes.last_mut().unwrap() ^= 1;
            replace_profile(profile, bob, 2, bytes);
        },
        name: None,
        listed: true,
    },
    Change {
        what: "the same profile under another version",
        make: |profile, bob| replace_profile(profile, bob, 2, bob.profile(1, "Bob", "")),
        name: None,
        listed: true,
    },
    Change {
        what: "a profile that is no record",
        make: |profile, bob| profile.damage_contact_profile_record_for_tests(&bob.account_id()),
        name: None,
        listed: true,
    },
    Change {
        what: "a newer profile that Bob signed",
        make: |profile, bob| replace_profile(profile, bob, 2, bob.profile(2, "Robert", "")),
        name: Some("Robert"),
        listed: true,
    },
];

/// Reads the list up to `last`, makes each change of [`CHANGES`] in the profile file and reads
/// `last` again: it must show what a reader that never checked anything shows, and Carol, who did
/// not change, must keep her name.
fn a_change_is_noticed_by(last: Read) {
    for change in CHANGES {
        let (home, [bob, carol, _]) = three_contacts();
        let profile = home.open_here().unwrap();
        let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
        let mut reader = Reader::new(&messenger, &profile, &usernames, 0);
        for read in OPENING {
            let (shown, _) = shown_by(&mut reader, read);
            assert!(shown.contains(&(of(&bob), Some("Bob".to_owned()))));
            if read == last {
                break;
            }
        }

        (change.make)(&profile, &bob);
        let (shown, unreadable) = shown_by(&mut reader, last);

        let what = change.what;
        let row = shown.iter().find(|(account, _)| *account == of(&bob));
        let expected = change
            .listed
            .then(|| (of(&bob), change.name.map(str::to_owned)));
        assert_eq!(row, expected.as_ref(), "{last:?}, {what}");
        assert_eq!(unreadable, usize::from(!change.listed), "{last:?}, {what}");
        assert!(shown.contains(&(of(&carol), Some("Carol".to_owned()))));
        let mut fresh = Reader::new(&messenger, &profile, &usernames, 0);
        assert_eq!(
            shown_by(&mut fresh, last),
            (shown, unreadable),
            "{last:?}, {what}: as with no check kept"
        );
    }
}

#[test]
fn the_names_notice_a_record_or_a_profile_that_changed_after_its_check() {
    a_change_is_noticed_by(Read::Names);
}

#[test]
fn a_page_notices_a_record_or_a_profile_that_changed_after_its_check() {
    a_change_is_noticed_by(Read::Page);
}

#[test]
fn the_page_of_a_start_notices_a_record_or_a_profile_that_changed_after_its_check() {
    a_change_is_noticed_by(Read::Start);
}

#[test]
fn the_row_of_one_contact_notices_a_profile_that_changed_after_its_check() {
    let (home, [bob, ..]) = three_contacts();
    let profile = home.open_here().unwrap();
    let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
    let mut reader = Reader::new(&messenger, &profile, &usernames, 0);
    shown_by(&mut reader, Read::Names);

    replace_profile(&profile, &bob, 2, bob.profile(2, "Robert", ""));

    let row = reader.contact_row(&of(&bob)).unwrap().unwrap();
    assert_eq!(row.name(), "Robert");
}

#[test]
fn a_contact_that_joins_the_list_is_checked_alone_and_the_others_are_not_checked_again() {
    let (home, [bob, ..]) = three_contacts();
    let profile = home.open_here().unwrap();
    let (messenger, usernames) = (messenger(&profile), UsernameConfig::standard().unwrap());
    let checks = checks_of_a_named_contact(&profile, &bob);
    let mut reader = Reader::new(&messenger, &profile, &usernames, 0);
    shown_by(&mut reader, Read::Names);
    let erin = added(&profile, mothers::provisioning_e());
    hold_profile(&profile, &erin, erin.profile(1, "Erin", ""));

    let (cost, _) = cost_of(|| {
        shown_by(&mut reader, Read::Page);
    });

    assert_eq!(cost, checks, "Erin alone");
}
