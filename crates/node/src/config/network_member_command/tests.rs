// SPDX-License-Identifier: AGPL-3.0-only
//! The three subcommands of `network-member`, read through the public `clap` entry
//! points.

use clap::Parser as _;

use super::*;
use crate::config::{Command, Config};

const ID: &str = "00ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e";

fn parsed(extra: &[&str]) -> Option<Command> {
    let arguments = [&["pigeon-node", "network-member"], extra].concat();
    Config::try_parse_from(arguments).ok()?.command
}

#[test]
fn each_subcommand_is_read_with_its_network() {
    let mut account_id = [0; ACCOUNT_ID_BYTES];
    account_id[1] = 0xff;
    for (at, byte) in (2..).zip(1..=30) {
        account_id[at] = byte;
    }
    for (arguments, action) in [
        (
            &["add", "a/file"][..],
            MemberAction::Add {
                file: PathBuf::from("a/file"),
            },
        ),
        (&["remove", ID], MemberAction::Remove { account_id }),
        (&["list"], MemberAction::List),
    ] {
        let expected = MemberCommand {
            network: NetworkId::new(b"one".to_vec()).unwrap(),
            action,
        };
        assert_eq!(
            parsed(&[arguments, &["--network", "6f6e65"]].concat()),
            Some(Command::NetworkMember(expected))
        );
        assert_eq!(parsed(arguments), None, "no network: {arguments:?}");
        let public = [arguments, &["--network", "6F"]].concat();
        assert_eq!(parsed(&public), None, "an uppercase digit");
    }
}

#[test]
fn what_is_no_account_id_or_no_subcommand_is_refused() {
    let upper = ID.to_uppercase();
    for account in ["", "00", &ID[2..], &format!("{ID}00"), &upper] {
        let arguments = ["remove", account, "--network", "6f6e65"];
        assert_eq!(parsed(&arguments), None, "{account:?}");
    }
    for arguments in [
        &["add", "--network", "6f6e65"][..],
        &["remove", "--network", "6f6e65"],
        &["list", "extra", "--network", "6f6e65"],
        &["put"],
        &[],
    ] {
        assert_eq!(parsed(arguments), None, "{arguments:?}");
    }
}
