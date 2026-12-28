// SPDX-License-Identifier: AGPL-3.0-only
//! The four subcommands of `object`, read through the public `clap` entry points.

use clap::Parser as _;

use super::*;
use crate::config::{Command, Config};

const ROOT_TEXT: &str = "00ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e";

const PEER: &str =
    "/ip4/203.0.114.7/tcp/4001/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
const OTHER_PEER: &str =
    "/ip4/203.0.114.8/tcp/4001/p2p/12D3KooWPjceQrSwdWXPyLLeABRXmuqt69Rg3sBYbU1Nft9HyQ6X";

fn parsed(extra: &[&str]) -> Option<Command> {
    let arguments = [&["pigeon-node", "object"], extra].concat();
    Config::try_parse_from(arguments).ok()?.command
}

#[test]
fn each_subcommand_is_read_with_its_network_or_the_public_one() {
    let mut root = [0; 32];
    root[1] = 0xff;
    for (at, byte) in (2..).zip(1..=30) {
        root[at] = byte;
    }
    for (arguments, action) in [
        (
            &["import", "a/file"][..],
            ObjectAction::Import {
                file: PathBuf::from("a/file"),
            },
        ),
        (
            &["remove", ROOT_TEXT],
            ObjectAction::Remove {
                root: ObjectRoot::new(root),
            },
        ),
        (&["list"], ObjectAction::List),
        (
            &["pull", "--peer", PEER, ROOT_TEXT, "--peer", OTHER_PEER],
            ObjectAction::Pull {
                root: ObjectRoot::new(root),
                peers: [PEER, OTHER_PEER]
                    .map(|text| parse_peer_addr(text).unwrap())
                    .to_vec(),
            },
        ),
    ] {
        let expected = |network| {
            Some(Command::Object(ObjectCommand {
                network,
                action: action.clone(),
            }))
        };
        assert_eq!(parsed(arguments), expected(None));
        let private = [arguments, &["--network", "6f6e65"]].concat();
        let network = NetworkId::new(b"one".to_vec()).unwrap();
        assert_eq!(parsed(&private), expected(Some(network)));
        let uppercase = [arguments, &["--network", "6F"]].concat();
        assert_eq!(parsed(&uppercase), None);
    }
}

#[test]
fn what_is_no_root_or_no_subcommand_is_refused() {
    let upper = ROOT_TEXT.to_uppercase();
    for root in ["", "00", &ROOT_TEXT[2..], &format!("{ROOT_TEXT}00"), &upper] {
        assert_eq!(parsed(&["remove", root]), None, "{root:?}");
    }
    for arguments in [
        &["import"][..],
        &["import", "one", "two"],
        &["remove"],
        &["pull", ROOT_TEXT],
        &["pull", "--peer", PEER],
        &["pull", "--peer", "/ip4/203.0.114.7/tcp/4001", ROOT_TEXT],
        &["list", "extra"],
        &["export", "file"],
        &[],
    ] {
        assert_eq!(parsed(arguments), None, "{arguments:?}");
    }
}
