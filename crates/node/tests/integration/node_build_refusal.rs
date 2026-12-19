// SPDX-License-Identifier: AGPL-3.0-only
//! A node that cannot be built says why and opens nothing: a configuration with a
//! limit out of its range makes `Node::with_identity` return `NodeError::Build`
//! with the reason of its limit group, and a listen address the transport refuses
//! returns `NodeError::Listen` with that address and leaves no listener open.
//!
//! `Config::validate` refuses these configurations first and the binary never
//! gets here with one; `with_identity` checks again because a library caller can
//! skip `validate`, so each test builds a `Config` that parses but is not valid.

use clap::Parser as _;
use libp2p::Multiaddr;
use pigeon_node::{
    config::Config,
    node::{Node, NodeError},
};
use pigeon_platform::error_chain::chain_text;

use crate::common::fixture::next_node_identity;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

const LISTEN_TCP: &str = "/ip4/127.0.0.1/tcp/0";

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node", "--listen", LISTEN_TCP];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

/// What building a node on `config` returns as its error.
fn build_error(config: &Config) -> NodeError {
    let identity = next_node_identity();
    Node::with_identity(config, &identity.keypair, &identity.own)
        .err()
        .expect("the configuration does not build a node")
}

/// A limit group: `flag` set to `refused` is out of range and the build names
/// `reason`; `accepted` is the least valid value of the same flag.
struct Group {
    name: &'static str,
    flag: &'static str,
    refused: &'static str,
    accepted: &'static str,
    reason: &'static str,
}

/// Builds a node on `refused` and expects `NodeError::Build` with the reason as
/// its source, then builds one on `accepted` (the twin: the same flag in range)
/// and expects a node.
fn assert_refused_by_name(group: &Group) -> Config {
    let config = parse(&[group.flag, group.refused]);
    let NodeError::Build(cause) = build_error(&config) else {
        panic!("{}: not a build error", group.name);
    };
    let message = cause.to_string();
    assert!(message.contains(group.reason), "{}: {message}", group.name);
    // The configuration is invalid for `validate` too, so the case is real.
    assert!(config.validate().is_err(), "{}", group.name);
    // The twin: the least valid value of the flag builds.
    let accepted = parse(&[group.flag, group.accepted]);
    let identity = next_node_identity();
    if let Err(error) = Node::with_identity(&accepted, &identity.keypair, &identity.own) {
        panic!(
            "{} at {}: {}",
            group.name,
            group.accepted,
            chain_text(&error)
        );
    }
    config
}

#[tokio::test]
async fn a_prefix_length_out_of_range_fails_the_build_naming_the_family() {
    // The gate limits name the address family, not the flag: `validate` adds the
    // flags (`--ipv4-prefix-bits / --ipv6-prefix-bits`) to the same reason.
    assert_refused_by_name(&Group {
        name: "connection gate",
        flag: "--ipv4-prefix-bits",
        refused: "0",
        accepted: "1",
        reason: "the IPv4 prefix length must be between 1 and 32 bits",
    });
    let config = parse(&["--ipv6-prefix-bits", "129"]);
    let NodeError::Build(cause) = build_error(&config) else {
        panic!("not a build error");
    };
    let message = cause.to_string();
    assert!(message.contains("IPv6 prefix length"), "{message}");
}

#[tokio::test]
async fn a_record_verification_limit_out_of_range_fails_the_build_and_the_thread_sum() {
    let config = assert_refused_by_name(&Group {
        name: "record verification",
        flag: "--max-concurrent-record-verifications",
        refused: "0",
        accepted: "1",
        reason: "--max-concurrent-record-verifications",
    });

    // `blocking_threads` reads the same limits and gives the message of the flag.
    let message = config.blocking_threads().unwrap_err();
    assert!(
        message.contains("--max-concurrent-record-verifications"),
        "{message}"
    );
}

#[tokio::test]
async fn a_mailbox_job_limit_out_of_range_fails_the_build_and_the_thread_sum() {
    let config = assert_refused_by_name(&Group {
        name: "mailbox jobs",
        flag: "--max-mailbox-register-jobs",
        refused: "0",
        accepted: "1",
        reason: "--max-mailbox-register-jobs",
    });

    let message = config.blocking_threads().unwrap_err();
    assert!(message.contains("--max-mailbox-register-jobs"), "{message}");
    // The twin: the sum of a valid configuration is a number.
    assert!(parse(&[]).blocking_threads().unwrap() > 0);
}

#[tokio::test]
async fn a_mailbox_budget_out_of_range_fails_the_build_naming_the_flag() {
    assert_refused_by_name(&Group {
        name: "mailbox budgets",
        flag: "--mailbox-read-budget-mib",
        refused: "0",
        accepted: "1",
        reason: "--mailbox-read-budget-mib must be 1 to 1024",
    });
}

#[tokio::test]
async fn a_directory_budget_out_of_range_fails_the_build_naming_the_flag() {
    assert_refused_by_name(&Group {
        name: "directory budgets",
        flag: "--directory-read-budget-mib",
        refused: "0",
        accepted: "1",
        reason: "--directory-read-budget-mib must be 1 to 1024",
    });
}

#[tokio::test]
async fn a_register_rate_out_of_range_fails_the_build_naming_the_flag() {
    assert_refused_by_name(&Group {
        name: "register rate",
        flag: "--register-burst-per-prefix",
        refused: "0",
        accepted: "1",
        reason: "--register-burst-per-prefix must be 1 to 1024",
    });
    let config = parse(&["--registers-per-hour-per-prefix", "3601"]);
    let NodeError::Build(cause) = build_error(&config) else {
        panic!("not a build error");
    };
    let message = cause.to_string();
    assert_eq!(message, "--registers-per-hour-per-prefix must be 1 to 3600");
}

/// A TCP port that nothing listens on now: bound to learn a free one, then
/// released.
fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn a_listen_address_the_transport_refuses_is_a_listen_error_and_no_listener_stays_open() {
    // The node serves plain TCP and QUIC. An address that is UDP without QUIC fits
    // neither, so the transport refuses it. It comes after a valid address, so
    // that address was already open when the refusal came, and the node must
    // close it again rather than return with it open.
    let port = free_port();
    let valid = format!("/ip4/127.0.0.1/tcp/{port}");
    let refused: Multiaddr = format!("/ip4/127.0.0.1/udp/{port}").parse().unwrap();
    let config = Config::try_parse_from([
        "pigeon-node",
        "--listen",
        valid.as_str(),
        "--listen",
        &refused.to_string(),
    ])
    .unwrap();
    assert_eq!(config.listen.len(), 2);

    let error = build_error(&config);

    let NodeError::Listen { addr, reason } = &error else {
        panic!("not a listen error: {error}");
    };
    assert_eq!(addr, &refused);
    assert_ne!(reason.to_string(), "");
    assert_eq!(error.to_string(), format!("cannot listen on {refused}"));
    assert_eq!(
        chain_text(&error),
        format!("cannot listen on {refused}: {reason}")
    );
    // No listener is open: the valid address of the same configuration refuses
    // a connection and is free to bind again.
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    assert!(TcpStream::connect(target).is_err());
    drop(TcpListener::bind(target).unwrap());
}

#[tokio::test]
async fn the_valid_address_of_the_refused_configuration_listens_when_it_is_alone() {
    // The twin of the test above: the same valid address, without the refused
    // one, is a node that listens, so the refusal is the other address's.
    let port = free_port();
    let valid = format!("/ip4/127.0.0.1/tcp/{port}");
    let config = Config::try_parse_from(["pigeon-node", "--listen", valid.as_str()]).unwrap();

    let identity = next_node_identity();
    let node = Node::with_identity(&config, &identity.keypair, &identity.own);

    assert!(node.is_ok());
    // The listener is open: the port is taken, as it is not after a refusal.
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    assert!(TcpStream::connect(target).is_ok());
}
