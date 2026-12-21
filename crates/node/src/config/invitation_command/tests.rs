// SPDX-License-Identifier: AGPL-3.0-only
//! `invitation create`, read through the public `clap` entry points.

use std::path::PathBuf;

use clap::Parser as _;
use libp2p::Multiaddr;

use crate::{
    admission_tokens::TokenTtl,
    config::{Command, Config},
    invitation_cli::InvitationRequest,
};

fn parsed(extra: &[&str]) -> Result<Option<Command>, clap::Error> {
    let mut arguments = vec!["pigeon-node", "invitation"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).map(|config| config.command)
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

#[test]
fn create_takes_an_address_and_the_default_lifetime_and_no_token() {
    assert_eq!(
        parsed(&["create", "--address", "/ip4/192.0.2.1/tcp/4001"]).unwrap(),
        Some(Command::InvitationCreate(InvitationRequest {
            with_token: false,
            ttl: TokenTtl::DEFAULT,
            addresses: vec![address("/ip4/192.0.2.1/tcp/4001")],
            out: None,
        }))
    );
}

#[test]
fn create_takes_every_option_and_keeps_the_addresses_in_order() {
    assert_eq!(
        parsed(&[
            "create",
            "--token",
            "--ttl",
            "2h",
            "--address",
            "/ip4/192.0.2.1/tcp/4001",
            "--address",
            "/ip6/2001:db8::1/udp/4001/quic-v1",
            "--out",
            "/run/invitation",
        ])
        .unwrap(),
        Some(Command::InvitationCreate(InvitationRequest {
            with_token: true,
            ttl: TokenTtl::new(std::time::Duration::from_secs(7_200)).unwrap(),
            addresses: vec![
                address("/ip4/192.0.2.1/tcp/4001"),
                address("/ip6/2001:db8::1/udp/4001/quic-v1"),
            ],
            out: Some(PathBuf::from("/run/invitation")),
        }))
    );
}

#[test]
fn create_without_an_address_is_refused() {
    assert!(parsed(&["create"]).is_err());
    assert!(parsed(&["create", "--token"]).is_err());
}

#[test]
fn create_refuses_an_address_that_is_not_a_multiaddr() {
    assert!(parsed(&["create", "--address", "192.0.2.1:4001"]).is_err());
}

#[test]
fn create_refuses_a_lifetime_out_of_range() {
    for ttl in ["59m", "31d", "0s", "7"] {
        assert!(
            parsed(&[
                "create",
                "--ttl",
                ttl,
                "--address",
                "/ip4/192.0.2.1/tcp/4001"
            ])
            .is_err(),
            "{ttl}"
        );
    }
}

#[test]
fn invitation_alone_asks_for_its_subcommand() {
    assert!(parsed(&[]).is_err());
}
