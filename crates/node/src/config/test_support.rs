// SPDX-License-Identifier: AGPL-3.0-only
//! What the configuration tests share: the command-line parser and a list of private peers.

use clap::Parser as _;
use libp2p::PeerId;

use super::Config;

/// The configuration of `pigeon-node` run with the arguments `extra`; the
/// parse must succeed (the refusals under test are the validation's).
pub(crate) fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

/// `count` values of `--private-peer` for the private network `network`, each peer at an
/// address of its own.
pub(crate) fn private_peers(network: &str, count: usize) -> Vec<String> {
    (1..=count)
        .map(|n| {
            format!(
                "{network}=/ip4/192.0.2.{n}/tcp/4001/p2p/{}",
                PeerId::random()
            )
        })
        .collect()
}
