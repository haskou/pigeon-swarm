// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new identities: off by default, a quota and a
//! network with the switch and not without it, and ids that are bytes.

use std::num::NonZeroU64;

use clap::Parser as _;
use pigeon_proto::identity_records::NetworkId;

use super::IdentityAdmissionError;
use crate::config::Config;
use crate::records::identity_doc::{IdentityAdmission, ServedNetworks};

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

fn error_of(extra: &[&str]) -> IdentityAdmissionError {
    parse(extra).identity_admission.policy().unwrap_err()
}

fn open(max_identities: u64, networks: &[&[u8]]) -> IdentityAdmission {
    let networks = networks
        .iter()
        .map(|bytes| NetworkId::new(bytes.to_vec()).unwrap());
    IdentityAdmission::Open {
        max_identities: NonZeroU64::new(max_identities).unwrap(),
        served_networks: ServedNetworks::new(networks).unwrap(),
    }
}

#[test]
fn new_identities_are_off_by_default_and_the_defaults_are_valid() {
    let config = parse(&[]);

    config.validate().unwrap();
    assert!(!config.identity_admission.allow_new_identities);
    assert_eq!(
        config.identity_admission.policy_or_closed(),
        IdentityAdmission::Closed
    );
}

#[test]
fn the_switch_with_a_quota_and_a_network_opens_the_node() {
    let config = parse(&[
        "--allow-new-identities",
        "--max-identities",
        "250",
        "--served-network",
        "7075626c6963",
    ]);

    config.validate().unwrap();
    assert_eq!(
        config.identity_admission.policy_or_closed(),
        open(250, &[b"public"])
    );
}

#[test]
fn several_networks_may_be_given_repeated_or_comma_separated() {
    let config = parse(&[
        "--allow-new-identities",
        "--max-identities",
        "1",
        "--served-network",
        "01,02",
        "--served-network",
        "ff",
    ]);

    config.validate().unwrap();
    assert_eq!(
        config.identity_admission.policy_or_closed(),
        open(1, &[&[1], &[2], &[0xff]])
    );
}

#[test]
fn the_switch_without_a_quota_is_refused() {
    assert_eq!(
        error_of(&["--allow-new-identities", "--served-network", "01"]),
        IdentityAdmissionError::MissingQuota
    );
}

#[test]
fn a_zero_quota_is_refused_with_and_without_the_switch() {
    for extra in [
        &[
            "--allow-new-identities",
            "--max-identities",
            "0",
            "--served-network",
            "01",
        ][..],
        &["--max-identities", "0"][..],
    ] {
        assert_eq!(error_of(extra), IdentityAdmissionError::ZeroQuota);
    }
}

#[test]
fn the_switch_without_a_served_network_is_refused() {
    assert_eq!(
        error_of(&["--allow-new-identities", "--max-identities", "5"]),
        IdentityAdmissionError::MissingServedNetwork
    );
}

#[test]
fn a_quota_or_a_network_without_the_switch_is_refused_instead_of_ignored() {
    assert_eq!(
        error_of(&["--max-identities", "5"]),
        IdentityAdmissionError::QuotaWithoutSwitch
    );
    assert_eq!(
        error_of(&["--served-network", "01"]),
        IdentityAdmissionError::NetworkWithoutSwitch
    );
}

#[test]
fn a_network_id_that_is_not_one_to_255_bytes_of_hexadecimal_is_refused() {
    let too_long = "ab".repeat(256);
    for bad in ["", "0", "abc", "zz", "0x01", "  ", &too_long] {
        assert_eq!(
            error_of(&[
                "--allow-new-identities",
                "--max-identities",
                "5",
                "--served-network",
                bad,
            ]),
            IdentityAdmissionError::BadNetworkId,
            "{bad:?}"
        );
    }
}

#[test]
fn the_longest_network_id_is_taken() {
    let longest = "ab".repeat(255);
    let config = parse(&[
        "--allow-new-identities",
        "--max-identities",
        "5",
        "--served-network",
        &longest,
    ]);

    config.validate().unwrap();
}

#[test]
fn a_configuration_that_validation_refuses_never_opens_the_node() {
    for extra in [
        &["--allow-new-identities"][..],
        &[
            "--allow-new-identities",
            "--max-identities",
            "0",
            "--served-network",
            "01",
        ][..],
        &["--allow-new-identities", "--max-identities", "5"][..],
        &["--max-identities", "5"][..],
    ] {
        let config = parse(extra);
        assert!(config.validate().is_err(), "{extra:?}");
        assert_eq!(
            config.identity_admission.policy_or_closed(),
            IdentityAdmission::Closed
        );
    }
}

#[test]
fn the_start_up_validation_names_the_flag() {
    let message = parse(&["--max-identities", "5"]).validate().unwrap_err();

    assert!(message.contains("--allow-new-identities"), "{message}");
}
