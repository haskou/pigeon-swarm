// SPDX-License-Identifier: AGPL-3.0-only
//! The validation of the floors (ADR 0012 section 10.2, row V10): one test per refusal and one for
//! the default.

use super::{FloorSetting, ProtocolFloorError, ProtocolFloors, WireProtocol, set_floor};
use crate::test_network::sdk_network as network;

fn setting(network_name: &[u8], protocol: &str, version: u32) -> FloorSetting {
    FloorSetting::new(network(network_name), protocol, version)
}

fn floors_of(settings: Vec<FloorSetting>) -> Result<ProtocolFloors, ProtocolFloorError> {
    ProtocolFloors::new(&[network(b"public"), network(b"private")], settings)
}

#[test]
fn the_default_floor_is_the_newest_id_of_every_protocol_on_every_network() {
    let floors = floors_of(Vec::new()).unwrap();

    for name in [&b"public"[..], &b"private"[..]] {
        assert_eq!(floors.floor(&network(name), WireProtocol::Mailbox), Some(1));
        assert_eq!(
            floors.floor(&network(name), WireProtocol::Directory),
            Some(0)
        );
    }
}

#[test]
fn the_default_floor_of_both_notify_protocols_is_one_on_every_network() {
    let floors = floors_of(Vec::new()).unwrap();

    for name in [&b"public"[..], &b"private"[..]] {
        for protocol in [WireProtocol::MailboxNotify, WireProtocol::IntroNotify] {
            assert_eq!(floors.floor(&network(name), protocol), Some(1));
        }
    }
}

#[test]
fn a_notify_floor_of_one_is_valid_for_both_notify_protocols() {
    let floors = floors_of(vec![
        setting(b"public", "mailbox-notify", 1),
        setting(b"public", "intro-notify", 1),
    ])
    .unwrap();

    assert_eq!(
        floors.floor(&network(b"public"), WireProtocol::MailboxNotify),
        Some(1)
    );
    assert_eq!(
        floors.floor(&network(b"public"), WireProtocol::IntroNotify),
        Some(1)
    );
}

#[test]
fn a_zero_and_a_two_are_refused_for_the_mailbox_notify_protocol() {
    for version in [0, 2] {
        let error = floors_of(vec![setting(b"public", "mailbox-notify", version)]).unwrap_err();

        assert_eq!(
            error,
            ProtocolFloorError::OutOfRange {
                protocol: "mailbox-notify",
                version,
                oldest: 1,
                newest: 1,
            }
        );
    }
}

#[test]
fn a_zero_and_a_two_are_refused_for_the_intro_notify_protocol() {
    for version in [0, 2] {
        let error = floors_of(vec![setting(b"public", "intro-notify", version)]).unwrap_err();

        assert_eq!(
            error,
            ProtocolFloorError::OutOfRange {
                protocol: "intro-notify",
                version,
                oldest: 1,
                newest: 1,
            }
        );
    }
}

#[test]
fn the_floor_of_a_network_that_the_client_does_not_have_is_none() {
    let floors = floors_of(Vec::new()).unwrap();

    assert_eq!(
        floors.floor(&network(b"other"), WireProtocol::Mailbox),
        None
    );
}

#[test]
fn the_only_valid_values_today_are_one_for_the_mailbox_and_zero_for_the_directory() {
    let floors = floors_of(vec![
        setting(b"public", "mailbox", 1),
        setting(b"public", "directory", 0),
    ])
    .unwrap();

    assert_eq!(
        floors.floor(&network(b"public"), WireProtocol::Mailbox),
        Some(1)
    );
    assert_eq!(
        floors.floor(&network(b"public"), WireProtocol::Directory),
        Some(0)
    );
}

#[test]
fn a_zero_is_refused_for_the_mailbox() {
    let error = floors_of(vec![setting(b"public", "mailbox", 0)]).unwrap_err();

    assert_eq!(
        error,
        ProtocolFloorError::OutOfRange {
            protocol: "mailbox",
            version: 0,
            oldest: 1,
            newest: 1,
        }
    );
}

#[test]
fn a_value_above_the_newest_id_is_refused() {
    let mailbox = floors_of(vec![setting(b"public", "mailbox", 2)]).unwrap_err();
    let directory = floors_of(vec![setting(b"public", "directory", 1)]).unwrap_err();

    assert!(matches!(
        mailbox,
        ProtocolFloorError::OutOfRange {
            version: 2,
            newest: 1,
            ..
        }
    ));
    assert!(matches!(
        directory,
        ProtocolFloorError::OutOfRange {
            version: 1,
            newest: 0,
            ..
        }
    ));
}

#[test]
fn an_unknown_protocol_is_refused() {
    let error = floors_of(vec![setting(b"public", "calls", 1)]).unwrap_err();

    assert_eq!(
        error,
        ProtocolFloorError::UnknownProtocol {
            key: "calls".to_owned()
        }
    );
}

#[test]
fn an_unknown_network_is_refused() {
    let error = floors_of(vec![setting(b"other", "mailbox", 1)]).unwrap_err();

    assert_eq!(error, ProtocolFloorError::UnknownNetwork);
}

#[test]
fn two_entries_for_one_network_and_protocol_are_refused() {
    let error = floors_of(vec![
        setting(b"public", "mailbox", 1),
        setting(b"public", "mailbox", 1),
    ])
    .unwrap_err();

    assert_eq!(
        error,
        ProtocolFloorError::Duplicate {
            protocol: "mailbox"
        }
    );
}

#[test]
fn the_same_protocol_on_two_networks_is_not_a_duplicate() {
    let floors = floors_of(vec![
        setting(b"public", "mailbox", 1),
        setting(b"private", "mailbox", 1),
    ]);

    assert!(floors.is_ok());
}

#[test]
fn the_table_holds_one_id_per_protocol_and_its_version_ends_the_id() {
    for protocol in WireProtocol::ALL {
        let last = protocol.id().rsplit('/').next();
        assert_eq!(last, Some(protocol.newest().to_string().as_str()));
        assert_eq!(protocol.oldest(), protocol.newest(), "one id per protocol");
        assert_eq!(WireProtocol::from_key(protocol.key()), Some(protocol));
    }
    assert_eq!(WireProtocol::Mailbox.id(), "/pigeon/mailbox/1");
    assert_eq!(WireProtocol::Directory.id(), "/pigeon/directory/0");
    assert_eq!(WireProtocol::MailboxNotify.id(), "/pigeon/mailbox-notify/1");
    assert_eq!(WireProtocol::IntroNotify.id(), "/pigeon/intro-notify/1");
}

#[test]
fn a_set_floor_is_found_by_its_network_and_its_protocol_only() {
    let set = vec![
        (network(b"public"), WireProtocol::Mailbox, 7),
        (network(b"private"), WireProtocol::Mailbox, 8),
        (network(b"public"), WireProtocol::Directory, 9),
    ];

    assert_eq!(
        set_floor(&set, &network(b"public"), WireProtocol::Mailbox),
        Some(7)
    );
    assert_eq!(
        set_floor(&set, &network(b"private"), WireProtocol::Mailbox),
        Some(8)
    );
    assert_eq!(
        set_floor(&set, &network(b"public"), WireProtocol::Directory),
        Some(9)
    );
    assert_eq!(
        set_floor(&set, &network(b"private"), WireProtocol::Directory),
        None
    );
    assert_eq!(
        set_floor(&[], &network(b"public"), WireProtocol::Mailbox),
        None
    );
}
