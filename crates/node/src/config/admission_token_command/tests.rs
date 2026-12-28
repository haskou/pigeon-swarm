// SPDX-License-Identifier: AGPL-3.0-only
//! The three subcommands of `admission-token`, read through the public `clap`
//! entry points.

use clap::Parser as _;
use pigeon_proto::identity_records::NetworkId;

use crate::{
    admission_cli::AdmissionCommand,
    admission_tokens::{DEFAULT_TTL_SECS, MAX_TTL_SECS, MIN_TTL_SECS, TokenId, TokenTtl},
    config::{Command, Config},
};

fn parsed(extra: &[&str]) -> Result<Option<Command>, clap::Error> {
    let mut arguments = vec!["pigeon-node", "admission-token"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).map(|config| config.command)
}

/// `command` for the public network.
const fn public(command: AdmissionCommand) -> Command {
    Command::AdmissionToken {
        network: None,
        command,
    }
}

fn ttl(secs: u64) -> TokenTtl {
    TokenTtl::new(std::time::Duration::from_secs(secs)).unwrap()
}

#[test]
fn issue_takes_the_default_lifetime_or_one_in_range() {
    assert_eq!(
        parsed(&["issue"]).unwrap(),
        Some(public(AdmissionCommand::Issue {
            ttl: TokenTtl::DEFAULT
        }))
    );
    assert_eq!(TokenTtl::DEFAULT.millis(), DEFAULT_TTL_SECS * 1_000);
    for (text, secs) in [
        ("1h", MIN_TTL_SECS),
        ("30d", MAX_TTL_SECS),
        ("90m", 5_400),
        ("86400s", 86_400),
    ] {
        assert_eq!(
            parsed(&["issue", "--ttl", text]).unwrap(),
            Some(public(AdmissionCommand::Issue { ttl: ttl(secs) })),
            "{text}"
        );
    }
}

#[test]
fn issue_refuses_a_lifetime_out_of_range_or_badly_written() {
    for text in ["59m", "31d", "0s", "7", "d", "-1h", "1.5h", "7 d", "7D", ""] {
        assert!(parsed(&["issue", "--ttl", text]).is_err(), "{text:?}");
    }
}

#[test]
fn list_takes_no_argument_and_revoke_takes_one_id() {
    assert_eq!(
        parsed(&["list"]).unwrap(),
        Some(public(AdmissionCommand::List))
    );
    assert!(parsed(&["list", "extra"]).is_err());
    let id = TokenId::from_bytes([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71]);
    assert_eq!(
        parsed(&["revoke", "0a1b2c3d4e5f6071"]).unwrap(),
        Some(public(AdmissionCommand::Revoke { id }))
    );
    for other in [
        "0A1B2C3D4E5F6071",
        "0a1b2c3d4e5f607",
        "0a1b2c3d4e5f60712",
        "xx1b2c3d4e5f6071",
    ] {
        assert!(parsed(&["revoke", other]).is_err(), "{other:?}");
    }
    assert!(parsed(&["revoke"]).is_err());
}

#[test]
fn a_subcommand_is_required_and_an_unknown_one_is_refused() {
    assert!(parsed(&[]).is_err());
    assert!(parsed(&["mint"]).is_err());
}

#[test]
fn the_mode_and_the_quota_are_read_after_the_subcommand_too() {
    let config = Config::try_parse_from([
        "pigeon-node",
        "admission-token",
        "issue",
        "--mailbox-admission",
        "token",
        "--max-mailboxes",
        "9",
    ])
    .unwrap();
    assert_eq!(
        config.admission_policy(),
        crate::registry::AdmissionPolicy::Token {
            max_mailboxes: std::num::NonZeroU64::new(9).unwrap()
        }
    );
}

#[test]
fn each_subcommand_takes_a_network_and_refuses_what_is_no_network_id() {
    let id = TokenId::from_bytes([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71]);
    let default = AdmissionCommand::Issue {
        ttl: TokenTtl::DEFAULT,
    };
    for (arguments, command) in [
        (&["issue"][..], default),
        (&["list"], AdmissionCommand::List),
        (
            &["revoke", "0a1b2c3d4e5f6071"],
            AdmissionCommand::Revoke { id },
        ),
    ] {
        let with = |network| [arguments, &["--network", network]].concat();
        assert_eq!(
            parsed(&with("6f6e65")).unwrap(),
            Some(Command::AdmissionToken {
                network: Some(NetworkId::new(b"one".to_vec()).unwrap()),
                command,
            })
        );
        for bad in ["", "6F6E65", "6f6e6", "one"] {
            assert!(parsed(&with(bad)).is_err(), "{arguments:?} {bad:?}");
        }
    }
}
