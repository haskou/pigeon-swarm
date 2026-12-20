// SPDX-License-Identifier: AGPL-3.0-only
//! `--allow-internal-addresses`: off by default, the switch admits RFC 1918,
//! ULA and CGNAT and never the address class.

use clap::Parser as _;
use libp2p::Multiaddr;
use pigeon_net::dial_filter::{DialPolicy, check_dial};

use super::{Config, test_support::parse};

fn admitted(config: &Config, text: &str) -> bool {
    let address: Multiaddr = text.parse().unwrap();
    check_dial(&address, config.dial_policy()).is_ok()
}

#[test]
fn the_default_policy_is_public_and_refuses_internal_ranges() {
    let config = parse(&[]);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.dial_policy(), DialPolicy::Public);
    for text in [
        "/ip4/10.0.0.1/tcp/4001",
        "/ip4/172.18.0.2/tcp/4001",
        "/ip4/192.168.1.1/tcp/4001",
        "/ip4/100.64.0.1/tcp/4001",
        "/ip6/fd00::1/tcp/4001",
    ] {
        assert!(!admitted(&config, text), "{text}");
    }
}

#[test]
fn the_setting_admits_the_internal_ranges_and_nothing_of_the_class() {
    let config = parse(&["--allow-internal-addresses"]);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.dial_policy(), DialPolicy::PublicPlusInternal);
    for text in [
        "/ip4/10.0.0.1/tcp/4001",
        "/ip4/172.18.0.2/tcp/4001",
        "/ip4/192.168.1.1/tcp/4001",
        "/ip4/100.64.0.1/tcp/4001",
        "/ip6/fd00::1/tcp/4001",
        "/ip4/1.1.1.1/tcp/4001",
    ] {
        assert!(admitted(&config, text), "{text}");
    }
    for text in [
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/169.254.1.1/tcp/4001",
        "/ip4/10.0.0.1/tcp/0",
        "/ip6/::1/tcp/4001",
        "/ip4/192.0.2.1/tcp/4001",
    ] {
        assert!(!admitted(&config, text), "{text}");
    }
}

#[test]
fn the_switch_takes_no_value() {
    assert!(Config::try_parse_from(["pigeon-node", "--allow-internal-addresses=maybe"]).is_err());
    assert!(
        parse(&["--allow-internal-addresses"])
            .dial
            .allow_internal_addresses
    );
    assert!(!parse(&[]).dial.allow_internal_addresses);
}
