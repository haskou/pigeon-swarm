// SPDX-License-Identifier: AGPL-3.0-only
//! The port registry in the node that starts today: every listener of a node
//! process is registered, a second listen on a port in use fails with the
//! error of the registry (libp2p would accept it, `SO_REUSEPORT`), a port 0
//! takes its port from the configured range, and a node that stops returns its
//! ports.

use std::net::{IpAddr, Ipv4Addr, TcpListener};

use clap::Parser as _;
use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_node::{
    config::Config,
    node::{Node, NodeError, NodeEvent},
    port_registry::{PortError, PortProtocol, PortRegistry},
};
use tokio::{sync::mpsc, sync::oneshot, task::JoinHandle};

use crate::common::{WAIT, fixture::next_node_identity};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn config(flags: &[&str]) -> Config {
    let mut args = vec!["pigeon-node"];
    args.extend_from_slice(flags);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();
    config
}

fn port_and_protocol(address: &Multiaddr) -> (PortProtocol, u16) {
    address
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some((PortProtocol::Tcp, port)),
            Protocol::Udp(port) => Some((PortProtocol::Udp, port)),
            _ => None,
        })
        .expect("a TCP or UDP address")
}

/// A node that runs until it is told to stop, with the pairs it reported.
struct Running {
    pairs: Vec<(PortProtocol, u16)>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Running {
    /// Starts the node on `flags` in `registry` and waits for one listen
    /// address per `--listen`.
    async fn start(registry: &PortRegistry, flags: &[&str], listeners: usize) -> Self {
        let identity = next_node_identity();
        let node = Node::with_registry(&config(flags), &identity.keypair, &identity.own, registry)
            .unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let (sender, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(node.run(
            async move {
                let _ = stopped.await;
            },
            sender,
        ));
        let mut pairs = Vec::new();
        tokio::time::timeout(WAIT, async {
            while pairs.len() < listeners {
                if let NodeEvent::Listening(address) = events.recv().await.unwrap() {
                    pairs.push(port_and_protocol(&address));
                }
            }
        })
        .await
        .expect("the node reported no listen address");
        Self { pairs, stop, task }
    }

    /// Stops the node and waits until it has ended, which drops its listeners.
    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("the node did not stop")
            .unwrap();
    }
}

#[tokio::test]
async fn a_second_tcp_listen_on_a_port_in_use_fails_with_the_registry_error() {
    let registry = PortRegistry::new();
    let first = Running::start(&registry, &["--listen", "/ip4/127.0.0.1/tcp/0"], 1).await;
    let (_, port) = first.pairs[0];
    let again = format!("/ip4/127.0.0.1/tcp/{port}");
    let identity = next_node_identity();
    let refused = Node::with_registry(
        &config(&["--listen", &again]),
        &identity.keypair,
        &identity.own,
        &registry,
    )
    .err()
    .expect("a second listen on a port in use must fail");
    let NodeError::Port { addr, reason } = refused else {
        panic!("not a port refusal: {refused}");
    };
    assert_eq!(addr.to_string(), again);
    assert_eq!(
        reason,
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port
        }
    );
    first.stop().await;
}

#[tokio::test]
async fn a_registry_that_does_not_know_the_listener_sees_its_port_in_use() {
    // The libp2p listener sets `SO_REUSEPORT`: only the probe of the operating
    // system refuses a node of another process, as it refuses this registry.
    let first = Running::start(
        &PortRegistry::new(),
        &["--listen", "/ip4/127.0.0.1/tcp/0"],
        1,
    )
    .await;
    let (_, port) = first.pairs[0];
    let other = PortRegistry::new();
    assert_eq!(
        other.claim(LOOPBACK, PortProtocol::Tcp, port).unwrap_err(),
        PortError::InUse {
            protocol: PortProtocol::Tcp,
            port
        }
    );
    first.stop().await;
}

#[tokio::test]
async fn the_tcp_and_udp_listeners_of_a_node_are_registered_and_a_later_request_fails() {
    let registry = PortRegistry::new();
    let node = Running::start(
        &registry,
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
        ],
        2,
    )
    .await;
    assert_eq!(node.pairs.len(), 2);
    for (protocol, port) in node.pairs.iter().copied() {
        assert_eq!(
            registry.claim(LOOPBACK, protocol, port).unwrap_err(),
            PortError::Held { protocol, port }
        );
    }
    let protocols: Vec<_> = node.pairs.iter().map(|(protocol, _)| *protocol).collect();
    assert!(protocols.contains(&PortProtocol::Tcp));
    assert!(protocols.contains(&PortProtocol::Udp));
    node.stop().await;
}

#[tokio::test]
async fn a_port_zero_listen_takes_its_port_from_the_configured_range() {
    let registry = PortRegistry::new();
    let node = Running::start(
        &registry,
        &[
            "--port-range-start",
            "31000",
            "--port-range-end",
            "31009",
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
        ],
        2,
    )
    .await;
    for (_, port) in &node.pairs {
        assert!((31_000..=31_009).contains(port), "port {port}");
    }
    node.stop().await;
}

#[tokio::test]
async fn the_default_listen_takes_its_port_from_the_default_range() {
    let registry = PortRegistry::new();
    let node = Running::start(&registry, &[], 1).await;
    let (protocol, port) = node.pairs[0];
    assert_eq!(protocol, PortProtocol::Tcp);
    assert!((29_169..=29_998).contains(&port), "port {port}");
    node.stop().await;
}

#[tokio::test]
async fn an_explicit_port_is_registered_as_given_outside_the_range() {
    // A port the operating system assigns lies outside the default range.
    let port = {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    assert!(!(29_169..=29_998).contains(&port), "port {port}");
    let registry = PortRegistry::new();
    let listen = format!("/ip4/127.0.0.1/tcp/{port}");
    let node = Running::start(&registry, &["--listen", &listen], 1).await;
    assert_eq!(node.pairs, [(PortProtocol::Tcp, port)]);
    assert_eq!(
        registry
            .claim(LOOPBACK, PortProtocol::Tcp, port)
            .unwrap_err(),
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port
        }
    );
    node.stop().await;
}

#[tokio::test]
async fn a_node_that_stops_returns_its_ports_for_reuse() {
    let registry = PortRegistry::new();
    let node = Running::start(
        &registry,
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
        ],
        2,
    )
    .await;
    let pairs = node.pairs.clone();
    node.stop().await;
    for (protocol, port) in pairs {
        drop(registry.claim(LOOPBACK, protocol, port).unwrap());
    }
}

#[tokio::test]
async fn the_nodes_of_one_process_share_the_registry_of_the_process() {
    let identity = next_node_identity();
    let first = Node::with_identity(
        &config(&["--listen", "/ip4/127.0.0.1/tcp/0"]),
        &identity.keypair,
        &identity.own,
    )
    .unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let (sender, mut events) = mpsc::unbounded_channel();
    let task = tokio::spawn(first.run(
        async move {
            let _ = stopped.await;
        },
        sender,
    ));
    let (_, port) = loop {
        if let NodeEvent::Listening(address) = events.recv().await.unwrap() {
            break port_and_protocol(&address);
        }
    };
    let again = format!("/ip4/127.0.0.1/tcp/{port}");
    let refused = Node::with_identity(
        &config(&["--listen", &again]),
        &identity.keypair,
        &identity.own,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            refused,
            NodeError::Port {
                reason: PortError::Held { port: held, .. },
                ..
            } if held == port
        ),
        "{refused}"
    );
    assert_eq!(
        PortRegistry::process()
            .claim(LOOPBACK, PortProtocol::Tcp, port)
            .unwrap_err(),
        PortError::Held {
            protocol: PortProtocol::Tcp,
            port
        }
    );
    stop.send(()).unwrap();
    task.await.unwrap();
}
