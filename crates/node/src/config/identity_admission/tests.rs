// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new identities: off by default, and a quota with
//! the switch and not without it.

use std::num::NonZeroU64;

use clap::Parser as _;

use super::IdentityAdmissionError;
use crate::config::{Config, test_support::parse};
use crate::records::identity_doc::IdentityAdmission;

fn error_of(extra: &[&str]) -> IdentityAdmissionError {
    parse(extra).identity_admission.policy().unwrap_err()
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
fn the_switch_with_a_quota_opens_the_node() {
    let config = parse(&["--allow-new-identities", "--max-identities", "250"]);

    config.validate().unwrap();
    assert_eq!(
        config.identity_admission.policy_or_closed(),
        IdentityAdmission::Open {
            max_identities: NonZeroU64::new(250).unwrap(),
        }
    );
}

#[test]
fn the_switch_without_a_quota_is_refused() {
    assert_eq!(
        error_of(&["--allow-new-identities"]),
        IdentityAdmissionError::MissingQuota
    );
}

#[test]
fn a_zero_quota_is_refused_with_and_without_the_switch() {
    for extra in [
        &["--allow-new-identities", "--max-identities", "0"][..],
        &["--max-identities", "0"][..],
    ] {
        assert_eq!(error_of(extra), IdentityAdmissionError::ZeroQuota);
    }
}

#[test]
fn a_quota_without_the_switch_is_refused_instead_of_ignored() {
    assert_eq!(
        error_of(&["--max-identities", "5"]),
        IdentityAdmissionError::QuotaWithoutSwitch
    );
}

#[test]
fn the_node_has_no_flag_that_lists_the_networks_it_serves() {
    let given = ["pigeon-node", "--served-network", "7075626c6963"];
    assert!(Config::try_parse_from(given).is_err());
}

#[test]
fn a_configuration_that_validation_refuses_never_opens_the_node() {
    for extra in [
        &["--allow-new-identities"][..],
        &["--allow-new-identities", "--max-identities", "0"][..],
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
