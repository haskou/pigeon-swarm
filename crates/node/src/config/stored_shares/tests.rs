// SPDX-License-Identifier: AGPL-3.0-only
//! The shares of the stored bytes: what each set gets, and the starts they refuse.

use std::num::NonZeroU64;

use super::*;
use crate::config::test_support::parse;

const MIB: u64 = 1 << 20;

/// The intro budget of 128 MiB: 1/8 of it is the floor of a budget.
const ROOMY_INTRO: &str = "134217728";

/// `count` networks on a node of `total` bytes, with `extra` flags.
fn node(count: usize, total: u64, extra: &[&str]) -> Config {
    let ids: Vec<String> = (1..=count).map(|id| format!("{id:02x}")).collect();
    let (ids, total) = (ids.join(","), total.to_string());
    let mut flags = vec![
        "--max-total-bytes",
        &total,
        "--intro-budget-bytes",
        ROOMY_INTRO,
        // Room for the connections of five networks.
        "--private-max-incoming-connections",
        "11",
    ];
    if count > 0 {
        flags.extend(["--private-network", &ids]);
    }
    flags.extend(extra);
    parse(&flags)
}

fn limits_of_the_first(config: &Config) -> Result<SetLimits, SetLimitsError> {
    config.private_limits(&config.private_networks().unwrap()[0])
}

#[test]
fn a_private_network_gets_an_eighth_of_each_limit_and_the_public_one_the_rest() {
    let total = 1024 * MIB;
    for (count, blobs, intro) in [
        (0, 1024 * MIB, 128 * MIB),
        (1, 896 * MIB, 112 * MIB),
        (3, 640 * MIB, 80 * MIB),
        (4, 512 * MIB, 64 * MIB),
    ] {
        let config = node(count, total, &[]);
        let public = config.public_limits().unwrap();
        assert_eq!(public.blobs.max_total_bytes, blobs, "{count} networks");
        assert_eq!(public.blobs, config.store_limits());
        assert_eq!(public.intro.budget_bytes(), intro, "{count} networks");
        assert_eq!(public.intro, config.intro_limits().unwrap());
        assert_eq!(public.handles, config.handles.config(blobs).unwrap());
    }
    let private = limits_of_the_first(&node(3, total, &[])).unwrap();
    assert_eq!(private.blobs.max_total_bytes, 128 * MIB);
    assert_eq!(private.intro.budget_bytes(), 16 * MIB);
    assert_eq!(private.intro.linking_reserve_bytes(), MIB);
    let handles = node(3, total, &[]).handles.config(128 * MIB).unwrap();
    assert_eq!(private.handles, handles);
}

#[test]
fn a_fifth_network_would_leave_the_public_one_less_than_half() {
    assert!(limits_of_the_first(&node(4, 1024 * MIB, &[])).is_ok());
    assert_eq!(
        limits_of_the_first(&node(5, 1024 * MIB, &[])).unwrap_err(),
        SetLimitsError::TooManyNetworks
    );
}

#[test]
fn a_mailbox_of_a_private_network_gets_a_mebibyte_of_its_share() {
    // The share is 128 MiB, so 128 mailboxes fit and 129 do not.
    for (count, fits) in [(127, true), (128, true), (129, false)] {
        let quota = format!("01={count}");
        let config = node(1, 1024 * MIB, &["--private-max-mailboxes", &quota]);
        let limits = limits_of_the_first(&config);
        assert_eq!(config.validate().is_ok(), fits, "{count}");
        if fits {
            let limits = limits.unwrap();
            assert_eq!(limits.blobs.mailbox_slots, NonZeroU64::new(count));
        } else {
            let refused = SetLimitsError::PrivateMailboxes { largest: 128 };
            assert_eq!(limits.unwrap_err(), refused);
        }
    }
}

#[test]
fn the_intro_budget_of_a_private_network_has_the_floor_of_every_budget() {
    for (budget, starts) in [
        (128 * MIB - 1, false),
        (128 * MIB, true),
        (128 * MIB + 1, true),
    ] {
        let config = parse(&[
            "--private-network",
            "01",
            "--intro-budget-bytes",
            &budget.to_string(),
        ]);
        assert_eq!(config.validate().is_ok(), starts, "{budget}");
    }
    let given = [
        "--private-network",
        "01",
        "--intro-budget-bytes",
        "134217727",
    ];
    let refusal = parse(&given).validate().unwrap_err();
    assert!(refusal.contains("--intro-budget-bytes"), "{refusal}");
    assert!(refusal.contains("134217728"), "{refusal}");
}

/// `count` private networks beside the public one, with no other flag than `extra`.
fn with_defaults(count: usize, extra: &[&str]) -> Config {
    let ids: Vec<String> = (1..=count).map(|id| format!("{id:02x}")).collect();
    let ids = ids.join(",");
    let network = ["--private-network", &ids];
    let flags = if count == 0 { &[][..] } else { &network[..] };
    parse(&[flags, extra].concat())
}

#[test]
fn a_node_with_private_networks_starts_with_the_defaults() {
    for (count, public, raised) in [
        (0, 64, None),
        (1, 112, Some(128 * MIB)),
        (2, 96, Some(128 * MIB)),
        (3, 80, Some(128 * MIB)),
        (4, 64, Some(128 * MIB)),
    ] {
        // The shares of the connections at the defaults allow three networks.
        let fewer = ["--private-max-incoming-connections", "14"];
        let extra = if count > 3 { &fewer[..] } else { &[][..] };
        let config = with_defaults(count, extra);
        assert_eq!(config.validate(), Ok(()), "{count} networks");
        let intro = config.intro_limits().unwrap();
        assert_eq!(intro.budget_bytes(), public * MIB, "{count} networks");
        assert_eq!(config.raised_intro_budget(), raised, "{count} networks");
        for network in config.private_networks().unwrap() {
            let private = config.private_limits(&network).unwrap();
            assert_eq!(private.intro.budget_bytes(), 16 * MIB, "{count} networks");
        }
    }
}

#[test]
fn a_sixteenth_of_the_quota_is_the_default_from_its_floor_on() {
    for (count, quota, budget) in [
        // 1/16 is under the floor of a budget: refused with and without a network.
        (0, 256 * MIB - 1, None),
        (1, 256 * MIB - 1, None),
        (0, 256 * MIB, Some(16 * MIB)),
        (1, 256 * MIB, Some(128 * MIB)),
        // 1/16 is 128 MiB: nothing is raised.
        (1, 2048 * MIB, Some(128 * MIB)),
        (1, 4096 * MIB, Some(256 * MIB)),
    ] {
        let config = with_defaults(count, &["--max-total-bytes", &quota.to_string()]);
        let case = format!("{count} networks, {quota} bytes");
        assert_eq!(config.validate().is_ok(), budget.is_some(), "{case}");
        if let Some(budget) = budget {
            assert_eq!(config.intro_budget_bytes(), budget, "{case}");
            let raised = (budget > quota / 16).then_some(budget);
            assert_eq!(config.raised_intro_budget(), raised, "{case}");
        }
    }
    let given = ["--intro-budget-bytes", "134217728"];
    assert_eq!(with_defaults(1, &given).raised_intro_budget(), None);
}

#[test]
fn an_explicit_linking_reserve_is_the_one_of_the_public_network() {
    let reserve = (3 * MIB).to_string();
    let config = node(1, 1024 * MIB, &["--intro-linking-reserve-bytes", &reserve]);
    let public = config.public_limits().unwrap();
    assert_eq!(public.intro.linking_reserve_bytes(), 3 * MIB);
    let private = limits_of_the_first(&config).unwrap();
    assert_eq!(private.intro.linking_reserve_bytes(), MIB);
}

#[test]
fn a_private_network_admits_by_token_or_not_at_all_whatever_the_public_one_does() {
    let open = [
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "9",
        "--allow-new-identities",
        "--max-identities",
        "5",
    ];
    let config = node(1, 1024 * MIB, &open);
    let limits = limits_of_the_first(&config).unwrap();
    assert_eq!(limits.registrations, AdmissionPolicy::Closed);
    let network = config.private_networks().unwrap()[0].id().clone();
    let closed = NetworkAdmission::new(network, IdentityAdmission::Closed);
    assert_eq!(limits.identities, closed);

    let config = node(
        1,
        1024 * MIB,
        &[&open[..], &["--private-max-mailboxes", "01=2"]].concat(),
    );
    assert_eq!(
        limits_of_the_first(&config).unwrap().registrations,
        AdmissionPolicy::Token {
            max_mailboxes: NonZeroU64::new(2).unwrap()
        }
    );
}

#[test]
fn the_empty_set_admits_nobody_on_the_most_open_node() {
    let config = node(
        1,
        1024 * MIB,
        &[
            "--mailbox-admission",
            "open",
            "--max-mailboxes",
            "9",
            "--allow-new-identities",
            "--max-identities",
            "5",
        ],
    );
    let limits = config.empty_limits().unwrap();
    assert_eq!(limits.registrations, AdmissionPolicy::Closed);
    assert_eq!(limits.blobs.mailbox_slots, None);
    assert_eq!(
        limits.identities,
        NetworkAdmission::public(IdentityAdmission::Closed)
    );
}
