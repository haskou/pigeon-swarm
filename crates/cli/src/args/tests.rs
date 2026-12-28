// SPDX-License-Identifier: AGPL-3.0-only
//! every flag, default and value-parser error of the command line.
//!
//! Written on the `clap` derive definition and kept unchanged across its
//! rewrite with the builder API: they parse through the `clap::Parser` trait
//! that `Cli` implements either way. The text of the refusals as the binary
//! prints them is pinned by `tests/it/cli_surface.rs`.

use std::path::PathBuf;

use clap::{CommandFactory as _, Parser as _, error::ErrorKind};
use pigeon_sdk::node_address::ThirdPartyAddresses;
use pigeon_sdk::profile::FirstRunChoice;
use pigeon_sdk::{
    ContactDeviceChangeKind, MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, NoticeAnswer, RetentionSetting,
};

use super::{
    AcceptInvitationArgs, AccountIdBytes, AddContactArgs, AnswerChangeArgs, ApproveLinkArgs,
    ChangePasswordArgs, Cli, Command, ContactDevicesArgs, ContactSource, CreateIdentityArgs,
    DeleteHistoryArgs, HistoryRetentionArgs, JoinNetworkArgs, LinkDeviceArgs, ListNetworksArgs,
    NodeIdArgs, ReceiveArgs, RecoverArgs, RecoverMode, ResendArgs, ResendFirstPublicationArgs,
    SeenChange, SendArgs, TrustArgs, UnlockArgs,
};

const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn parse(arguments: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("pigeon-cli").chain(arguments.iter().copied()))
}

fn refusal(arguments: &[&str]) -> clap::Error {
    parse(arguments).expect_err("the command line must be refused")
}

fn send(arguments: &[&str]) -> SendArgs {
    match parse(arguments).expect("a valid `send`").command {
        Command::Send(args) => args,
        other => panic!("not a `send`: {other:?}"),
    }
}

fn resend(arguments: &[&str]) -> ResendArgs {
    match parse(arguments).expect("a valid `resend`").command {
        Command::Resend(args) => args,
        other => panic!("not a `resend`: {other:?}"),
    }
}

fn receive(arguments: &[&str]) -> ReceiveArgs {
    match parse(arguments).expect("a valid `receive`").command {
        Command::Receive(args) => args,
        other => panic!("not a `receive`: {other:?}"),
    }
}

fn add_contact(arguments: &[&str]) -> AddContactArgs {
    match parse(arguments).unwrap().command {
        Command::AddContact(args) => args,
        other => panic!("not add-contact: {other:?}"),
    }
}

fn accept_invitation(arguments: &[&str]) -> AcceptInvitationArgs {
    match parse(arguments).unwrap().command {
        Command::AcceptInvitation(args) => args,
        other => panic!("not accept-invitation: {other:?}"),
    }
}

fn create_identity(arguments: &[&str]) -> CreateIdentityArgs {
    match parse(arguments).expect("a valid `create-identity`").command {
        Command::CreateIdentity(args) => args,
        other => panic!("not a `create-identity`: {other:?}"),
    }
}

fn recover(arguments: &[&str]) -> RecoverArgs {
    match parse(arguments).expect("a valid `recover`").command {
        Command::Recover(args) => args,
        other => panic!("not a `recover`: {other:?}"),
    }
}

fn answer_change(arguments: &[&str]) -> AnswerChangeArgs {
    match parse(arguments).expect("a valid `answer-change`").command {
        Command::AnswerChange(args) => args,
        other => panic!("not an `answer-change`: {other:?}"),
    }
}

fn unlock(arguments: &[&str]) -> UnlockArgs {
    match parse(arguments).expect("a valid `unlock`").command {
        Command::Unlock(args) => args,
        other => panic!("not an `unlock`: {other:?}"),
    }
}

fn node_id(arguments: &[&str]) -> NodeIdArgs {
    match parse(arguments).expect("a valid `node-id`").command {
        Command::NodeId(args) => args,
        other => panic!("not a `node-id`: {other:?}"),
    }
}

fn list_networks(arguments: &[&str]) -> ListNetworksArgs {
    match parse(arguments).expect("a valid `list-networks`").command {
        Command::ListNetworks(args) => args,
        other => panic!("not a `list-networks`: {other:?}"),
    }
}

fn join_network(arguments: &[&str]) -> JoinNetworkArgs {
    match parse(arguments).expect("a valid `join-network`").command {
        Command::JoinNetwork(args) => args,
        other => panic!("not a `join-network`: {other:?}"),
    }
}

fn change_arguments(arguments: &[&str]) -> ChangePasswordArgs {
    match parse(arguments).expect("a valid `change-password`").command {
        Command::ChangePassword(args) => args,
        other => panic!("not a `change-password`: {other:?}"),
    }
}

fn path(text: &str) -> PathBuf {
    PathBuf::from(text)
}

// ---- the program ------------------------------------------------------------

#[test]
fn the_program_is_named_pigeon_cli_and_carries_the_package_version() {
    let command = Cli::command();
    assert_eq!(command.get_name(), "pigeon-cli");
    assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
}

#[test]
fn the_program_has_exactly_the_twenty_seven_commands() {
    let command = Cli::command();
    let mut names: Vec<&str> = command
        .get_subcommands()
        .map(clap::Command::get_name)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "accept-invitation",
            "add-contact",
            "answer-change",
            "approve-link",
            "change-password",
            "contact-devices",
            "create-identity",
            "delete-history",
            "devices",
            "end-network",
            "forget-key-store-attempts",
            "history-retention",
            "join-network",
            "link-device",
            "list-networks",
            "node-id",
            "publish-device-list",
            "receive",
            "reconfirm",
            "recover",
            "resend",
            "resend-first-publication",
            "revoke-device",
            "send",
            "unlock",
            "use-network",
            "verify"
        ]
    );
}

#[test]
fn a_command_line_without_a_command_is_refused_with_the_help() {
    assert_eq!(
        refusal(&[]).kind(),
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    );
}

#[test]
fn an_unknown_command_is_refused() {
    assert_eq!(refusal(&["seed"]).kind(), ErrorKind::InvalidSubcommand);
}

#[test]
fn a_flag_of_the_program_that_does_not_exist_is_refused() {
    assert_eq!(
        refusal(&["--password", "x"]).kind(),
        ErrorKind::UnknownArgument
    );
}

#[test]
fn help_and_version_are_requests_not_commands() {
    assert_eq!(refusal(&["--help"]).kind(), ErrorKind::DisplayHelp);
    assert_eq!(refusal(&["-h"]).kind(), ErrorKind::DisplayHelp);
    assert_eq!(refusal(&["--version"]).kind(), ErrorKind::DisplayVersion);
    assert_eq!(refusal(&["-V"]).kind(), ErrorKind::DisplayVersion);
    assert_eq!(refusal(&["send", "--help"]).kind(), ErrorKind::DisplayHelp);
}

/// The one flag that reads the environment: the setting of the addresses someone else wrote.
const SWITCH: &str = "allow_internal_addresses";

#[test]
fn only_the_switch_of_internal_addresses_is_bound_to_the_environment() {
    let mut command = Cli::command();
    command.build();
    for subcommand in command.get_subcommands() {
        for argument in subcommand.get_arguments() {
            if argument.get_id() == SWITCH {
                assert_eq!(
                    argument.get_env().and_then(|name| name.to_str()),
                    Some("PIGEON_ALLOW_INTERNAL_ADDRESSES"),
                    "`{}`",
                    subcommand.get_name()
                );
                continue;
            }
            assert!(
                argument.get_env().is_none(),
                "`{}` of `{}` reads the environment",
                argument.get_id(),
                subcommand.get_name()
            );
        }
    }
}

#[test]
fn no_flag_takes_a_password_a_seed_or_a_message() {
    let mut command = Cli::command();
    command.build();
    for subcommand in command.get_subcommands() {
        for argument in subcommand.get_arguments() {
            let id = argument.get_id().as_str();
            assert!(
                !["password", "seed", "message", "text"].contains(&id),
                "`{id}` of `{}` carries a secret on the command line",
                subcommand.get_name()
            );
        }
    }
}

// ---- send -------------------------------------------------------------------

#[test]
fn send_reads_every_flag() {
    let args = send(&[
        "send",
        "--profile",
        "me.db",
        "--password-file",
        "pass",
        "--node",
        NODE,
        "--network",
        "7075626c6963",
        "--to",
        "friend.card",
        "--card-out",
        "me.card",
    ]);
    assert_eq!(args.profile.profile, path("me.db"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.node, [NODE]);
    assert_eq!(args.network.0, b"public");
    assert_eq!(args.to, path("friend.card"));
    assert_eq!(args.card_out, Some(path("me.card")));
}

#[test]
fn resend_reads_every_flag_and_has_no_card_out() {
    let args = resend(&[
        "resend",
        "--profile",
        "me.db",
        "--password-file",
        "pass",
        "--node",
        NODE,
        "--network",
        "7075626c6963",
        "--to",
        "friend.card",
    ]);
    assert_eq!(args.profile.profile, path("me.db"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.node, [NODE]);
    assert_eq!(args.network.0, b"public");
    assert_eq!(args.to, path("friend.card"));
    let error = refusal(&[
        "resend",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c",
        "--card-out",
        "x",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn send_leaves_the_password_file_and_the_card_out_unset_by_default() {
    let args = send(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c",
    ]);
    assert_eq!(args.profile.password_file, None);
    assert_eq!(args.card_out, None);
}

#[test]
fn send_accepts_the_equals_form_and_repeated_nodes_in_order() {
    let second = "/ip4/127.0.0.2/tcp/2/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
    let args = send(&[
        "send",
        "--profile=p",
        "--node",
        NODE,
        "--node",
        second,
        "--network=70",
        "--to=c",
    ]);
    assert_eq!(args.node, [NODE, second]);
}

#[test]
fn send_reads_a_network_id_in_either_case() {
    let args = send(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "AbCd",
        "--to",
        "c",
    ]);
    assert_eq!(args.network.0, [0xab, 0xcd]);
}

#[test]
fn send_resend_and_receive_require_each_of_their_flags() {
    let tables = [
        (
            "send",
            [
                ("--profile", "p"),
                ("--node", NODE),
                ("--network", "70"),
                ("--to", "c"),
            ],
        ),
        (
            "resend",
            [
                ("--profile", "p"),
                ("--node", NODE),
                ("--network", "70"),
                ("--to", "c"),
            ],
        ),
        (
            "receive",
            [
                ("--profile", "p"),
                ("--node", NODE),
                ("--network", "70"),
                ("--card-out", "c"),
            ],
        ),
    ];
    for (command, full) in tables {
        for missing in 0..full.len() {
            let mut arguments = vec![command];
            for (index, (flag, value)) in full.iter().enumerate() {
                if index != missing {
                    arguments.extend([*flag, *value]);
                }
            }
            let error = refusal(&arguments);
            let case = format!("{command} without {}", full[missing].0);
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument, "{case}");
            assert!(
                error.to_string().contains(full[missing].0),
                "{case}: {error}"
            );
        }
    }
}

#[test]
fn send_refuses_a_network_id_of_odd_length_and_an_empty_one() {
    for text in ["abc", ""] {
        let error = refusal(&[
            "send",
            "--profile",
            "p",
            "--node",
            NODE,
            "--network",
            text,
            "--to",
            "c",
        ]);
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "network `{text}`");
    }
    let odd = refusal(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "abc",
        "--to",
        "c",
    ]);
    assert!(
        odd.to_string()
            .contains("expected an even number of hexadecimal digits, at least two"),
        "{odd}"
    );
}

#[test]
fn send_refuses_the_network_flag_twice() {
    let error = refusal(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--network",
        "71",
        "--to",
        "c",
    ]);
    assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
}

#[test]
fn send_refuses_a_flag_that_belongs_to_another_command() {
    let error = refusal(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c",
        "--expect-stdin",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn send_refuses_a_flag_without_its_value() {
    let error = refusal(&[
        "send",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c",
        "--card-out",
    ]);
    assert_eq!(error.kind(), ErrorKind::InvalidValue);
}

#[test]
fn send_refuses_an_empty_path() {
    let error = refusal(&[
        "send",
        "--profile",
        "",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c",
    ]);
    assert_eq!(error.kind(), ErrorKind::InvalidValue);
}

// ---- add-contact ------------------------------------------------------------

#[test]
fn add_contact_reads_the_profile_the_password_file_and_the_card() {
    let args = add_contact(&[
        "add-contact",
        "--profile",
        "p",
        "--card",
        "bob.card",
        "--password-file",
        "pass",
    ]);
    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert!(
        matches!(&args.contact, ContactSource::Card(card) if *card == path("bob.card")),
        "{:?}",
        args.contact
    );
    assert_eq!(args.network.0, b"public");
}

/// A full username in its canonical text.
const USERNAME: &str = "alice#0123-4567-89AB-CDEF";

#[test]
fn add_contact_reads_a_full_username_as_the_sdk_does_with_its_node_and_network() {
    let typed = " Alice#0123456789abcdef ";
    let args = add_contact(&[
        "add-contact",
        "--profile",
        "p",
        "--username",
        typed,
        "--node",
        NODE,
        "--network",
        "6e31",
    ]);

    let ContactSource::Username { username, node } = &args.contact else {
        panic!("{:?}", args.contact);
    };
    assert_eq!(username.to_string(), USERNAME);
    assert_eq!(node, NODE);
    assert_eq!(args.network.0, b"n1");
}

#[test]
fn add_contact_takes_one_network_and_refuses_text_that_is_not_hexadecimal() {
    let command = |network| {
        [
            "add-contact",
            "--profile",
            "p",
            "--card",
            "c",
            "--network",
            network,
        ]
    };

    assert_eq!(add_contact(&command("6e31")).network.0, b"n1");
    assert_eq!(refusal(&command("n1")).kind(), ErrorKind::ValueValidation);
}

#[test]
fn add_contact_requires_a_profile_a_contact_and_the_node_of_a_username() {
    for arguments in [
        vec!["add-contact", "--card", "c"],
        vec!["add-contact", "--profile", "p"],
        vec!["add-contact", "--profile", "p", "--node", NODE],
        vec!["add-contact", "--profile", "p", "--username", USERNAME],
    ] {
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::MissingRequiredArgument,
            "{arguments:?}"
        );
    }
}

#[test]
fn add_contact_takes_a_card_alone() {
    let with_card = ["add-contact", "--profile", "p", "--card", "c"];
    for others in [
        vec!["--node", NODE],
        vec!["--username", USERNAME, "--node", NODE],
    ] {
        let arguments = [&with_card, others.as_slice()].concat();
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::ArgumentConflict,
            "{arguments:?}"
        );
    }
}

// ---- accept-invitation ------------------------------------------------------

#[test]
fn accept_invitation_reads_the_profile_the_network_and_the_path_or_a_dash() {
    let args = accept_invitation(&[
        "accept-invitation",
        "--profile",
        "p",
        "--network",
        "7075626c6963",
        "--password-file",
        "pass",
        "invitation.txt",
    ]);
    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.network.0, b"public");
    assert_eq!(args.invitation, path("invitation.txt"));

    let from_input = accept_invitation(&[
        "accept-invitation",
        "--profile",
        "p",
        "--network",
        "70",
        "-",
    ]);
    assert_eq!(from_input.invitation, path("-"));
}

#[test]
fn accept_invitation_requires_a_profile_a_network_and_an_invitation() {
    for arguments in [
        vec!["accept-invitation", "--network", "70", "-"],
        vec!["accept-invitation", "--profile", "p", "-"],
        vec!["accept-invitation", "--profile", "p", "--network", "70"],
    ] {
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::MissingRequiredArgument,
            "{arguments:?}"
        );
    }
}

#[test]
fn accept_invitation_takes_no_node() {
    let error = refusal(&[
        "accept-invitation",
        "--profile",
        "p",
        "--network",
        "70",
        "--node",
        "x",
        "-",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

// ---- end-network and use-network ---------------------------------------------

#[test]
fn end_network_reads_the_profile_the_network_and_the_switch() {
    let line = [
        "end-network",
        "--profile",
        "p",
        "--password-file",
        "pass",
        "--network",
        "66616D",
    ];
    for (more, goes_on) in [(&[][..], false), (&["--even-if-revocation-waits"], true)] {
        let Command::EndNetwork(args) = parse(&[&line, more].concat()).unwrap().command else {
            panic!("not an `end-network`");
        };
        assert_eq!(args.profile.profile, path("p"));
        assert_eq!(args.profile.password_file, Some(path("pass")));
        assert_eq!(args.network.0, b"fam");
        assert_eq!(args.even_if_revocation_waits, goes_on);
    }
}

#[test]
fn use_network_reads_the_profile_and_the_network() {
    let line = ["use-network", "--profile", "p", "--network", "70"];
    let Command::UseNetwork(args) = parse(&line).unwrap().command else {
        panic!("not a `use-network`");
    };
    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, None);
    assert_eq!(args.network.0, b"p");
}

#[test]
fn both_need_a_profile_and_one_network_and_take_no_node() {
    for command in ["end-network", "use-network"] {
        for missing in [&["--network", "70"][..], &["--profile", "p"]] {
            let error = refusal(&[&[command], missing].concat());
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
        let line = [command, "--profile", "p", "--network", "70"];
        let node = refusal(&[&line[..], &["--node", NODE]].concat());
        assert_eq!(node.kind(), ErrorKind::UnknownArgument, "{command}");
        let twice = refusal(&[&line[..], &["--network", "71"]].concat());
        assert_eq!(twice.kind(), ErrorKind::ArgumentConflict, "{command}");
        let text = refusal(&[command, "--profile", "p", "--network", "family"]);
        assert_eq!(text.kind(), ErrorKind::ValueValidation, "{command}");
    }
    let switch = refusal(&[
        "use-network",
        "--profile",
        "p",
        "--network",
        "70",
        "--even-if-revocation-waits",
    ]);
    assert_eq!(switch.kind(), ErrorKind::UnknownArgument);
}

// ---- verify and reconfirm -------------------------------------------------

fn trust_arguments(arguments: &[&str]) -> TrustArgs {
    match parse(arguments).unwrap().command {
        Command::Verify(args) | Command::Reconfirm(args) => args,
        other => panic!("not verify or reconfirm: {other:?}"),
    }
}

#[test]
fn verify_and_reconfirm_read_the_profile_the_password_file_and_the_card() {
    for command in ["verify", "reconfirm"] {
        let args = trust_arguments(&[
            command,
            "--profile",
            "p",
            "--card",
            "bob.card",
            "--password-file",
            "pass",
        ]);
        assert_eq!(args.profile.profile, path("p"));
        assert_eq!(args.profile.password_file, Some(path("pass")));
        assert_eq!(args.card, path("bob.card"));
    }
    assert!(matches!(
        parse(&["verify", "--profile", "p", "--card", "c"])
            .unwrap()
            .command,
        Command::Verify(_)
    ));
    assert!(matches!(
        parse(&["reconfirm", "--profile", "p", "--card", "c"])
            .unwrap()
            .command,
        Command::Reconfirm(_)
    ));
}

#[test]
fn verify_and_reconfirm_require_a_profile_and_a_card() {
    for command in ["verify", "reconfirm"] {
        for arguments in [
            vec![command, "--card", "c"],
            vec![command, "--profile", "p"],
        ] {
            assert_eq!(
                refusal(&arguments).kind(),
                ErrorKind::MissingRequiredArgument,
                "{arguments:?}"
            );
        }
    }
}

#[test]
fn verify_and_reconfirm_take_no_number_and_no_node() {
    // The number comes on standard input only: no flag and no positional
    // value takes it.
    let number = "12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890";
    for command in ["verify", "reconfirm"] {
        for flag in ["--number", "--safety-number", "--node", "--network"] {
            let error = refusal(&[command, "--profile", "p", "--card", "c", flag, number]);
            assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{flag}");
        }
        let error = refusal(&[command, "--profile", "p", "--card", "c", number]);
        assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{command}");
    }
}

// ---- contact-devices ----------------------------------------------------------

const ACCOUNT: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

fn contact_devices(more: &[&str]) -> ContactDevicesArgs {
    let mut arguments = vec!["contact-devices", "--profile", "p", "--account", ACCOUNT];
    arguments.extend(more);
    match parse(&arguments)
        .expect("a valid `contact-devices`")
        .command
    {
        Command::ContactDevices(args) => args,
        other => panic!("not a `contact-devices`: {other:?}"),
    }
}

#[test]
fn contact_devices_reads_the_account_and_the_line_to_end() {
    let shown = contact_devices(&[]);
    assert_eq!(shown.account, AccountIdBytes([0xa1; 32]));
    assert_eq!(shown.got_it, None);
    assert_eq!(shown.profile.profile, PathBuf::from("p"));

    for (word, kind) in [
        ("removed", ContactDeviceChangeKind::Removed),
        ("added", ContactDeviceChangeKind::Added),
    ] {
        let seen = contact_devices(&["--got-it", word, "--count", "3"]);
        assert_eq!(seen.got_it, Some(SeenChange { kind, count: 3 }), "{word}");
    }
}

#[test]
fn contact_devices_refuses_an_account_of_another_length_and_one_that_is_not_hexadecimal() {
    for (account, reason) in [
        ("a1a1", "an account id has 64 hexadecimal digits"),
        ("zz", "expected hexadecimal digits only"),
    ] {
        let error = refusal(&["contact-devices", "--profile", "p", "--account", account]);
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        assert!(error.to_string().contains(reason), "{error}");
    }
}

// ---- delete-history and history-retention --------------------------------------

fn delete_history(arguments: &[&str]) -> DeleteHistoryArgs {
    match parse(arguments).expect("a valid `delete-history`").command {
        Command::DeleteHistory(args) => args,
        other => panic!("not a `delete-history`: {other:?}"),
    }
}

fn history_retention(arguments: &[&str]) -> HistoryRetentionArgs {
    match parse(arguments)
        .expect("a valid `history-retention`")
        .command
    {
        Command::HistoryRetention(args) => args,
        other => panic!("not a `history-retention`: {other:?}"),
    }
}

#[test]
fn delete_history_reads_the_profile_the_password_file_and_the_card_of_to() {
    let args = delete_history(&[
        "delete-history",
        "--profile",
        "p",
        "--to",
        "bob.card",
        "--password-file",
        "pass",
    ]);

    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.to, path("bob.card"));
}

#[test]
fn delete_history_requires_a_profile_and_a_to_and_takes_no_card_node_or_network() {
    for arguments in [
        vec!["delete-history", "--to", "c"],
        vec!["delete-history", "--profile", "p"],
    ] {
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::MissingRequiredArgument,
            "{arguments:?}"
        );
    }
    for flag in ["--card", "--node", "--network"] {
        let error = refusal(&["delete-history", "--profile", "p", "--to", "c", flag, "x"]);
        assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{flag}");
    }
}

#[test]
fn history_retention_keep_reads_the_count_and_off_reads_none() {
    let keep = history_retention(&[
        "history-retention",
        "--profile",
        "p",
        "--keep",
        "250",
        "--password-file",
        "pass",
    ]);
    assert_eq!(keep.profile.profile, path("p"));
    assert_eq!(keep.profile.password_file, Some(path("pass")));
    assert_eq!(keep.keep, Some(RetentionSetting::new(250).unwrap()));

    let off = history_retention(&["history-retention", "--profile", "p", "--off"]);
    assert_eq!(off.keep, None);
}

#[test]
fn history_retention_takes_the_two_ends_of_the_range_and_refuses_one_step_outside() {
    let at = |rows: u32| {
        history_retention(&[
            "history-retention",
            "--profile",
            "p",
            "--keep",
            &rows.to_string(),
        ])
        .keep
        .map(RetentionSetting::rows)
    };
    assert_eq!(at(MIN_RETENTION_ROWS), Some(MIN_RETENTION_ROWS));
    assert_eq!(at(MAX_RETENTION_ROWS), Some(MAX_RETENTION_ROWS));

    for refused in [
        (MIN_RETENTION_ROWS - 1).to_string(),
        (MAX_RETENTION_ROWS + 1).to_string(),
        "0".to_owned(),
        "-5".to_owned(),
        "many".to_owned(),
        String::new(),
    ] {
        // The equals form, so that "-5" is a value and not a flag.
        let keep = format!("--keep={refused}");
        let error = refusal(&["history-retention", "--profile", "p", &keep]);
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{refused:?}");
    }
}

#[test]
fn history_retention_needs_exactly_one_of_keep_and_off() {
    assert_eq!(
        refusal(&["history-retention", "--profile", "p"]).kind(),
        ErrorKind::MissingRequiredArgument
    );
    assert_eq!(
        refusal(&[
            "history-retention",
            "--profile",
            "p",
            "--keep",
            "100",
            "--off"
        ])
        .kind(),
        ErrorKind::ArgumentConflict
    );
    assert_eq!(
        refusal(&["history-retention", "--keep", "100"]).kind(),
        ErrorKind::MissingRequiredArgument,
        "a profile is required"
    );
}

#[test]
fn history_retention_names_the_range_in_its_refusal_and_its_help() {
    let range = format!("from {MIN_RETENTION_ROWS} to {MAX_RETENTION_ROWS}");
    let error = refusal(&["history-retention", "--profile", "p", "--keep", "5"]);
    assert!(error.to_string().contains(&range), "{error}");

    let mut command = Cli::command();
    command.build();
    let help = command
        .find_subcommand_mut("history-retention")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(help.contains(&range), "{help}");
}

// ---- receive ----------------------------------------------------------------

fn receive_base() -> Vec<&'static str> {
    vec![
        "receive",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
        "--card-out",
        "c",
    ]
}

#[test]
fn receive_reads_every_flag() {
    let mut arguments = receive_base();
    arguments.extend([
        "--timeout-secs",
        "5",
        "--expect-stdin",
        "--expect-sender",
        "alice.card",
        "--password-file",
        "pass",
    ]);
    let args = receive(&arguments);
    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.node, [NODE]);
    assert_eq!(args.network.0, [0x70]);
    assert_eq!(args.card_out, path("c"));
    assert_eq!(args.timeout_secs, 5);
    assert!(args.expect_stdin);
    assert_eq!(args.expect_sender, Some(path("alice.card")));
}

#[test]
fn receive_refuses_an_expect_sender_flag_with_no_card() {
    let mut arguments = receive_base();
    arguments.push("--expect-sender");
    assert_eq!(refusal(&arguments).kind(), ErrorKind::InvalidValue);
}

#[test]
fn receive_takes_the_largest_timeout_and_zero() {
    for (text, expected) in [("0", 0), ("18446744073709551615", u64::MAX)] {
        let mut arguments = receive_base();
        arguments.extend(["--timeout-secs", text]);
        assert_eq!(receive(&arguments).timeout_secs, expected);
    }
}

#[test]
fn receive_refuses_a_timeout_that_is_not_an_unsigned_number() {
    for (text, reason) in [
        ("soon", "invalid digit found in string"),
        ("-1", "invalid digit found in string"),
        ("", "cannot parse integer from empty string"),
        (
            "18446744073709551616",
            "number too large to fit in target type",
        ),
    ] {
        // The `=` form: a bare `-1` would be read as a flag.
        let joined = format!("--timeout-secs={text}");
        let mut arguments: Vec<&str> = receive_base();
        arguments.push(&joined);
        let error = refusal(&arguments);
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "timeout `{text}`");
        assert!(
            error
                .to_string()
                .contains(&format!("for '--timeout-secs <TIMEOUT_SECS>': {reason}")),
            "{error}"
        );
    }
}

#[test]
fn receive_refuses_a_value_for_the_expect_stdin_switch() {
    let mut arguments = receive_base();
    arguments.push("--expect-stdin=yes");
    assert_eq!(refusal(&arguments).kind(), ErrorKind::TooManyValues);
}

#[test]
fn receive_refuses_a_network_id_that_is_not_hexadecimal() {
    let error = refusal(&[
        "receive",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "xyz",
        "--card-out",
        "c",
    ]);
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
}

#[test]
fn receive_refuses_a_flag_that_belongs_to_another_command() {
    let mut arguments = receive_base();
    arguments.extend(["--to", "c"]);
    assert_eq!(refusal(&arguments).kind(), ErrorKind::UnknownArgument);
}

// ---- create-identity --------------------------------------------------------

fn create_base() -> Vec<&'static str> {
    vec![
        "create-identity",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
    ]
}

#[test]
fn create_identity_reads_every_flag_and_every_repeated_network_in_order() {
    let args = create_identity(&[
        "create-identity",
        "--profile",
        "p",
        "--password-file",
        "pass",
        "--node",
        NODE,
        "--network",
        "70",
        "--network",
        "7172",
        "--one-time-prekeys",
        "3",
    ]);
    assert_eq!(args.profile.profile, path("p"));
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.node, NODE);
    assert_eq!(args.networks, [vec![0x70], vec![0x71, 0x72]]);
    assert_eq!(args.one_time_prekeys, 3);
}

#[test]
fn create_identity_refuses_a_seed_on_a_non_terminal_unless_the_flag_is_given() {
    assert!(!create_identity(&create_base()).allow_non_terminal_seed_output);

    let mut arguments = create_base();
    arguments.push("--allow-non-terminal-seed-output");
    assert!(create_identity(&arguments).allow_non_terminal_seed_output);
}

#[test]
fn only_create_identity_has_the_seed_output_flag() {
    let error = refusal(&[
        "recover",
        "--profile",
        "p",
        "--node",
        NODE,
        "--allow-non-terminal-seed-output",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn create_identity_requires_a_network() {
    let error = refusal(&["create-identity", "--profile", "p", "--node", NODE]);
    assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    assert!(error.to_string().contains("--network"), "{error}");
}

#[test]
fn send_and_create_identity_refuse_a_network_id_that_is_not_hexadecimal() {
    for (arguments, expected) in [
        (
            vec![
                "send",
                "--profile",
                "p",
                "--node",
                NODE,
                "--network",
                "zz",
                "--to",
                "c",
            ],
            "invalid value 'zz' for '--network <NETWORK>': expected hexadecimal digits only \
             (0-9, a-f)",
        ),
        (
            vec![
                "create-identity",
                "--profile",
                "p",
                "--node",
                NODE,
                "--network",
                "0g",
            ],
            "expected hexadecimal digits only (0-9, a-f)",
        ),
    ] {
        let error = refusal(&arguments);
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{arguments:?}");
        assert!(
            error.to_string().contains(expected),
            "{arguments:?}: {error}"
        );
    }
}

#[test]
fn create_identity_refuses_the_node_flag_twice() {
    let mut arguments = create_base();
    arguments.extend(["--node", NODE]);
    assert_eq!(refusal(&arguments).kind(), ErrorKind::ArgumentConflict);
}

#[test]
fn create_identity_refuses_a_prekey_count_that_is_not_an_unsigned_number() {
    for text in ["many", "-1", ""] {
        let joined = format!("--one-time-prekeys={text}");
        let mut arguments: Vec<&str> = create_base();
        arguments.push(&joined);
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::ValueValidation,
            "count `{text}`"
        );
    }
}

#[test]
fn create_identity_leaves_a_count_above_the_batch_limit_to_the_command() {
    // The limit is checked where the batch is built, not by the parser.
    let mut arguments = create_base();
    arguments.extend(["--one-time-prekeys", "1000"]);
    assert_eq!(create_identity(&arguments).one_time_prekeys, 1000);
}

// ---- recover ----------------------------------------------------------------

#[test]
fn recover_reads_every_flag() {
    let args = recover(&[
        "recover",
        "--profile",
        "p",
        "--password-file",
        "pass",
        "--node",
        NODE,
        "--one-time-prekeys",
        "7",
    ]);
    assert_eq!(args.profile.password_file, Some(path("pass")));
    assert_eq!(args.one_time_prekeys, 7);
}

#[test]
fn recover_and_create_identity_require_a_profile_and_a_node() {
    for (arguments, missing) in [
        (
            vec!["create-identity", "--profile", "p", "--network", "70"],
            "--node",
        ),
        (
            vec!["create-identity", "--node", NODE, "--network", "70"],
            "--profile",
        ),
        (vec!["recover", "--profile", "p"], "--node"),
        (vec!["recover", "--node", NODE], "--profile"),
    ] {
        let error = refusal(&arguments);
        assert_eq!(
            error.kind(),
            ErrorKind::MissingRequiredArgument,
            "{arguments:?}"
        );
        assert!(
            error.to_string().contains(missing),
            "{arguments:?}: {error}"
        );
    }
}

#[test]
fn recover_has_no_network_flag() {
    let error = refusal(&[
        "recover",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "70",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn recover_has_no_seed_flag() {
    let error = refusal(&["recover", "--profile", "p", "--node", NODE, "--seed", "x"]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn recover_refuses_a_negative_prekey_count() {
    let error = refusal(&[
        "recover",
        "--profile",
        "p",
        "--node",
        NODE,
        "--one-time-prekeys",
        "-3",
    ]);
    assert_eq!(error.kind(), ErrorKind::UnknownArgument);
}

#[test]
fn recover_makes_a_profile_unless_a_settling_flag_is_given() {
    let plain = recover(&["recover", "--profile", "p", "--node", NODE]);
    assert_eq!(plain.mode, RecoverMode::Recover);
    let finish = recover(&["recover", "--profile", "p", "--node", NODE, "--finish"]);
    assert_eq!(finish.mode, RecoverMode::Finish);
    let give_up = recover(&["recover", "--profile", "p", "--node", NODE, "--give-up"]);
    assert_eq!(give_up.mode, RecoverMode::GiveUp);
    let resume = recover(&["recover", "--profile", "p", "--node", NODE, "--resume"]);
    assert_eq!(resume.mode, RecoverMode::Resume);
}

#[test]
fn recover_refuses_resume_beside_either_settling_flag() {
    for other in ["--finish", "--give-up"] {
        let error = refusal(&[
            "recover",
            "--profile",
            "p",
            "--node",
            NODE,
            "--resume",
            other,
        ]);
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{other}");
    }
}

#[test]
fn recover_refuses_finish_and_give_up_together() {
    let error = refusal(&[
        "recover",
        "--profile",
        "p",
        "--node",
        NODE,
        "--finish",
        "--give-up",
    ]);
    assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
}

#[test]
fn accept_data_loss_is_taken_with_give_up_only() {
    let base = ["recover", "--profile", "p", "--node", NODE];
    let plain = recover(&[&base[..], &["--give-up"]].concat());
    let accepted = recover(&[&base[..], &["--give-up", "--accept-data-loss"]].concat());
    assert!(!plain.accept_data_loss, "never accepted by default");
    assert!(accepted.accept_data_loss);
    for refused in [
        vec!["--accept-data-loss"],
        vec!["--finish", "--accept-data-loss"],
        vec!["--resume", "--accept-data-loss"],
    ] {
        let error = refusal(&[&base[..], &refused[..]].concat());
        assert!(
            matches!(
                error.kind(),
                ErrorKind::MissingRequiredArgument | ErrorKind::ArgumentConflict
            ),
            "{refused:?}: {error}"
        );
    }
}

#[test]
fn only_the_password_only_flag_gives_the_password_only_choice() {
    assert_eq!(
        create_identity(&create_base()).first_run,
        FirstRunChoice::FollowSelection
    );
    let mut arguments = create_base();
    arguments.push("--password-only");
    assert_eq!(
        create_identity(&arguments).first_run,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
    );
    let plain = recover(&["recover", "--profile", "p", "--node", NODE]);
    assert_eq!(plain.first_run, FirstRunChoice::FollowSelection);
    let chosen = recover(&[
        "recover",
        "--profile",
        "p",
        "--node",
        NODE,
        "--password-only",
    ]);
    assert_eq!(
        chosen.first_run,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

#[test]
fn recover_refuses_the_password_only_flag_beside_a_settling_flag() {
    for other in ["--finish", "--give-up", "--resume"] {
        let error = refusal(&[
            "recover",
            "--profile",
            "p",
            "--node",
            NODE,
            "--password-only",
            other,
        ]);
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{other}");
    }
}

#[test]
fn recover_settling_flags_take_no_value() {
    let error = refusal(&["recover", "--profile", "p", "--node", NODE, "--finish=yes"]);
    assert_eq!(error.kind(), ErrorKind::TooManyValues);
}

#[test]
fn answer_change_takes_one_change_and_one_answer() {
    let mine = answer_change(&[
        "answer-change",
        "--profile",
        "p",
        "--change",
        "7",
        "--answer",
        "mine",
    ]);
    let not_mine = answer_change(&[
        "answer-change",
        "--profile",
        "p",
        "--change",
        "8",
        "--answer",
        "not-mine",
    ]);

    assert_eq!((mine.change, mine.answer), (7, NoticeAnswer::Mine));
    assert_eq!(
        (not_mine.change, not_mine.answer),
        (8, NoticeAnswer::NotMine)
    );
}

#[test]
fn answer_change_refuses_an_answer_that_is_neither_mine_nor_not_mine() {
    for word in ["dismiss", "all", "Mine", ""] {
        let error = refusal(&[
            "answer-change",
            "--profile",
            "p",
            "--change",
            "7",
            "--answer",
            word,
        ]);
        assert_eq!(error.kind(), ErrorKind::InvalidValue, "{word}");
    }
}

#[test]
fn answer_change_needs_both_the_change_and_the_answer_and_has_no_dismiss_all() {
    for arguments in [
        vec!["answer-change", "--profile", "p", "--answer", "mine"],
        vec!["answer-change", "--profile", "p", "--change", "7"],
        vec![
            "answer-change",
            "--profile",
            "p",
            "--all",
            "--answer",
            "mine",
        ],
        vec!["answer-change", "--profile", "p", "--dismiss"],
    ] {
        assert!(parse(&arguments).is_err(), "{arguments:?}");
    }
}

#[test]
fn answer_change_refuses_a_change_that_is_not_a_number() {
    let error = refusal(&[
        "answer-change",
        "--profile",
        "p",
        "--change",
        "-1",
        "--answer",
        "mine",
    ]);
    assert_ne!(error.kind(), ErrorKind::DisplayHelp);
    let error = refusal(&[
        "answer-change",
        "--profile",
        "p",
        "--change",
        "x",
        "--answer",
        "mine",
    ]);
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
}

#[test]
fn unlock_takes_a_profile_and_an_optional_password_file_and_nothing_else() {
    let plain = unlock(&["unlock", "--profile", "p"]);
    let with_file = unlock(&["unlock", "--profile", "p", "--password-file", "f"]);

    assert_eq!(plain.profile.profile, path("p"));
    assert_eq!(plain.profile.password_file, None);
    assert_eq!(with_file.profile.password_file, Some(path("f")));
}

#[test]
fn unlock_and_change_password_refuse_the_flags_they_do_not_have() {
    for (command, flag) in [
        ("unlock", vec!["--node", NODE]),
        ("unlock", vec!["--network", "7075626c6963"]),
        ("unlock", vec!["--password-only"]),
        ("unlock", vec!["--new-password-file", "n"]),
        ("change-password", vec!["--node", NODE]),
        ("change-password", vec!["--password", "secret"]),
        ("change-password", vec!["--new-password", "secret"]),
    ] {
        let mut arguments = vec![command, "--profile", "p"];
        arguments.extend(flag.iter().copied());
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::UnknownArgument,
            "{arguments:?}"
        );
    }
}

#[test]
fn unlock_needs_a_profile() {
    assert_eq!(
        refusal(&["unlock"]).kind(),
        ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn change_password_takes_a_profile_and_two_optional_password_files() {
    let plain = change_arguments(&["change-password", "--profile", "p"]);
    let with_files = change_arguments(&[
        "change-password",
        "--profile",
        "p",
        "--password-file",
        "old",
        "--new-password-file",
        "new",
    ]);

    assert_eq!(plain.new_password_file, None);
    assert_eq!(with_files.profile.password_file, Some(path("old")));
    assert_eq!(with_files.new_password_file, Some(path("new")));
}

// ---- devices and revoke-device ----------------------------------------------

#[test]
fn devices_reads_the_profile_and_the_password_file() {
    let command = parse(&["devices", "--profile", "p.db"])
        .expect("a valid `devices`")
        .command;
    let Command::Devices(args) = command else {
        panic!("not a `devices`: {command:?}");
    };
    assert_eq!(args.profile.profile, path("p.db"));
    assert_eq!(args.profile.password_file, None);

    let command = parse(&["devices", "--profile", "p.db", "--password-file", "pw"])
        .expect("a valid `devices` with a password file")
        .command;
    let Command::Devices(args) = command else {
        panic!("not a `devices`: {command:?}");
    };
    assert_eq!(args.profile.password_file, Some(path("pw")));
}

#[test]
fn revoke_device_reads_the_profile_the_node_and_the_device() {
    let command = parse(&[
        "revoke-device",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--device",
        "42",
    ])
    .expect("a valid `revoke-device`")
    .command;
    let Command::RevokeDevice(args) = command else {
        panic!("not a `revoke-device`: {command:?}");
    };
    assert_eq!(args.profile.profile, path("p.db"));
    assert_eq!(args.node, NODE);
    assert_eq!(args.device.get(), 42);
}

// ---- link-device and approve-link -------------------------------------------

fn link_device(arguments: &[&str]) -> LinkDeviceArgs {
    let command = parse(arguments).expect("a valid `link-device`").command;
    let Command::LinkDevice(args) = command else {
        panic!("not a `link-device`: {command:?}");
    };
    args
}

fn approve_link(arguments: &[&str]) -> ApproveLinkArgs {
    let command = parse(arguments).expect("a valid `approve-link`").command;
    let Command::ApproveLink(args) = command else {
        panic!("not an `approve-link`: {command:?}");
    };
    args
}

#[test]
fn link_device_reads_the_profile_the_node_and_the_password_file() {
    let args = link_device(&["link-device", "--profile", "new.db", "--node", NODE]);
    assert_eq!(args.profile.profile, path("new.db"));
    assert_eq!(args.profile.password_file, None);
    assert_eq!(args.node, NODE);
    assert_eq!(args.first_run, FirstRunChoice::FollowSelection);

    let args = link_device(&[
        "link-device",
        "--profile",
        "new.db",
        "--password-file",
        "pw",
        "--node",
        NODE,
        "--password-only",
    ]);
    assert_eq!(args.profile.password_file, Some(path("pw")));
    assert_eq!(
        args.first_run,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

#[test]
fn link_device_requires_a_profile_and_one_node() {
    for arguments in [
        &["link-device", "--node", NODE][..],
        &["link-device", "--profile", "new.db"][..],
    ] {
        assert_eq!(
            refusal(arguments).kind(),
            ErrorKind::MissingRequiredArgument,
            "{arguments:?}"
        );
    }
    assert_eq!(
        refusal(&[
            "link-device",
            "--profile",
            "new.db",
            "--node",
            NODE,
            "--node",
            NODE
        ])
        .kind(),
        ErrorKind::ArgumentConflict
    );
}

#[test]
fn link_device_and_approve_link_refuse_the_flags_they_do_not_have() {
    for (command, profile, flag, value) in [
        ("link-device", "new.db", "--network", Some("1")),
        ("link-device", "new.db", "--code", Some("1")),
        ("link-device", "new.db", "--device", Some("1")),
        ("approve-link", "alice.db", "--code", None),
        ("approve-link", "alice.db", "--password-only", None),
        ("approve-link", "alice.db", "--device", None),
    ] {
        let mut arguments = vec![command, "--profile", profile, "--node", NODE];
        // `approve-link` takes its network; `link-device` takes none.
        if command == "approve-link" {
            arguments.extend(["--network", "7075626c6963"]);
        }
        arguments.push(flag);
        arguments.extend(value);
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::UnknownArgument,
            "{arguments:?}"
        );
    }
}

#[test]
fn approve_link_reads_the_profile_the_node_and_the_network() {
    let args = approve_link(&[
        "approve-link",
        "--profile",
        "alice.db",
        "--node",
        NODE,
        "--network",
        "7075626C6963",
    ]);
    assert_eq!(args.profile.profile, path("alice.db"));
    assert_eq!(args.profile.password_file, None);
    assert_eq!(args.node, NODE);
    assert_eq!(args.network.0, b"public".to_vec());

    let args = approve_link(&[
        "approve-link",
        "--profile",
        "alice.db",
        "--password-file",
        "pw",
        "--node",
        NODE,
        "--network",
        "7075626c6963",
    ]);
    assert_eq!(args.profile.password_file, Some(path("pw")));
}

#[test]
fn approve_link_requires_a_profile_a_node_and_a_network() {
    let full = [
        "approve-link",
        "--profile",
        "alice.db",
        "--node",
        NODE,
        "--network",
        "7075626c6963",
    ];
    for left_out in ["--profile", "--node", "--network"] {
        let at = full
            .iter()
            .position(|flag| *flag == left_out)
            .expect("the flag is in the full line");
        let mut arguments = full.to_vec();
        arguments.drain(at..=at + 1);
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::MissingRequiredArgument,
            "{left_out}"
        );
    }
}

#[test]
fn approve_link_refuses_a_network_that_is_not_hexadecimal() {
    assert_eq!(
        refusal(&[
            "approve-link",
            "--profile",
            "alice.db",
            "--node",
            NODE,
            "--network",
            "public"
        ])
        .kind(),
        ErrorKind::ValueValidation
    );
}

#[test]
fn the_linking_commands_take_no_password_code_check_code_or_answer_argument() {
    let mut command = Cli::command();
    command.build();
    for (name, wanted) in [
        (
            "link-device",
            &[
                "allow_internal_addresses",
                "help",
                "node",
                "password_file",
                "password_only",
                "profile",
            ][..],
        ),
        (
            "approve-link",
            &[
                "allow_internal_addresses",
                "help",
                "network",
                "node",
                "password_file",
                "profile",
            ][..],
        ),
    ] {
        let subcommand = command.find_subcommand(name).expect("the command exists");
        let mut ids: Vec<&str> = subcommand
            .get_arguments()
            .map(|argument| argument.get_id().as_str())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, wanted, "{name}");
        assert!(
            subcommand
                .get_arguments()
                .filter(|argument| argument.get_id() != SWITCH)
                .all(|argument| argument.get_env().is_none()),
            "{name} reads the environment"
        );
    }
}

// ---- node-id -----------------------------------------------------------------

#[test]
fn node_id_takes_a_name_and_a_port_as_its_one_argument() {
    let args = node_id(&["node-id", "node.example.org:2049"]);
    assert_eq!(args.endpoint.host(), "node.example.org");
    assert_eq!(args.endpoint.port(), 2049);
}

#[test]
fn node_id_keeps_an_ipv4_address_as_an_address() {
    let args = node_id(&["node-id", "192.0.2.7:4001"]);
    assert_eq!(
        args.endpoint.multiaddr().to_string(),
        "/ip4/192.0.2.7/tcp/4001"
    );
}

#[test]
fn node_id_refuses_what_the_typed_address_of_the_sdk_refuses_with_its_message() {
    // The case table of the grammar is in `pigeon-sdk`; this is the one wiring case.
    let error = refusal(&["node-id", "node.example.org"]);
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
    assert!(
        error.to_string().contains("the node address has no port"),
        "{error}"
    );
}

#[test]
fn node_id_without_an_address_or_with_a_second_one_is_refused() {
    assert_eq!(
        refusal(&["node-id"]).kind(),
        ErrorKind::MissingRequiredArgument
    );
    assert_eq!(
        refusal(&["node-id", "a.example:1", "b.example:2"]).kind(),
        ErrorKind::UnknownArgument
    );
}

#[test]
fn node_id_takes_no_profile_password_file_or_node_flag() {
    for flag in ["--profile", "--password-file", "--node", "--peer"] {
        assert_eq!(
            refusal(&["node-id", "a.example:1", flag, "x"]).kind(),
            ErrorKind::UnknownArgument,
            "{flag}"
        );
    }
}

// ---- resend-first-publication -----------------------------------------------

fn resend_first_publication(arguments: &[&str]) -> ResendFirstPublicationArgs {
    match parse(arguments)
        .expect("a valid `resend-first-publication`")
        .command
    {
        Command::ResendFirstPublication(args) => args,
        other => panic!("not a `resend-first-publication`: {other:?}"),
    }
}

#[test]
fn resend_first_publication_takes_the_profile_and_no_node_by_default() {
    let args = resend_first_publication(&["resend-first-publication", "--profile", "p.db"]);

    assert_eq!(args.profile.profile, std::path::PathBuf::from("p.db"));
    assert_eq!(args.node, None);
}

#[test]
fn resend_first_publication_takes_another_address_of_the_node_with_node() {
    let args = resend_first_publication(&[
        "resend-first-publication",
        "--profile",
        "p.db",
        "--node",
        NODE,
    ]);

    assert_eq!(args.node.as_deref(), Some(NODE));
}

#[test]
fn resend_first_publication_refuses_a_missing_profile_and_a_seed_or_device_flag() {
    assert_eq!(
        refusal(&["resend-first-publication"]).kind(),
        ErrorKind::MissingRequiredArgument
    );
    for flag in ["--seed", "--device", "--accept-data-loss"] {
        assert_eq!(
            refusal(&["resend-first-publication", "--profile", "p.db", flag, "x"]).kind(),
            ErrorKind::UnknownArgument,
            "{flag}"
        );
    }
}

// ---- --allow-internal-addresses ---------------------------------------------

/// A valid command line of each command that dials, without the switch.
const DIALING_COMMANDS: [&[&str]; 12] = [
    &[
        "send",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c.card",
    ],
    &[
        "resend",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
        "--to",
        "c.card",
    ],
    &[
        "receive",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
        "--card-out",
        "me.card",
    ],
    &["add-contact", "--profile", "p.db", "--card", "c.card"],
    &[
        "add-contact",
        "--profile",
        "p.db",
        "--username",
        USERNAME,
        "--node",
        NODE,
    ],
    &[
        "create-identity",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
    ],
    &["recover", "--profile", "p.db", "--node", NODE],
    &[
        "revoke-device",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--device",
        "42",
    ],
    &[
        "publish-device-list",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
    ],
    &["resend-first-publication", "--profile", "p.db"],
    &["link-device", "--profile", "p.db", "--node", NODE],
    &[
        "approve-link",
        "--profile",
        "p.db",
        "--node",
        NODE,
        "--network",
        "70",
    ],
];

/// The setting that `command` carries, for the commands that dial.
fn third_party_of(command: &Command) -> ThirdPartyAddresses {
    match command {
        Command::Send(args) => args.dial.third_party,
        Command::Resend(args) => args.dial.third_party,
        Command::Receive(args) => args.dial.third_party,
        Command::AddContact(args) => args.dial.third_party,
        Command::CreateIdentity(args) => args.dial.third_party,
        Command::Recover(args) => args.dial.third_party,
        Command::RevokeDevice(args) => args.dial.third_party,
        Command::PublishDeviceList(args) => args.dial.third_party,
        Command::ResendFirstPublication(args) => args.dial.third_party,
        Command::LinkDevice(args) => args.dial.third_party,
        Command::ApproveLink(args) => args.dial.third_party,
        other => panic!("`{other:?}` does not dial an address someone else wrote"),
    }
}

#[test]
fn the_flag_admits_internal_addresses_for_every_command_that_dials_wherever_it_stands() {
    for line in DIALING_COMMANDS {
        let after = [line, &["--allow-internal-addresses"]].concat();
        let before = [&["--allow-internal-addresses"], line].concat();
        for arguments in [after, before] {
            let command = parse(&arguments).expect("a valid command line").command;
            assert_eq!(
                third_party_of(&command),
                ThirdPartyAddresses::AdmitInternal,
                "{arguments:?}"
            );
        }
    }
}

#[test]
fn the_flag_takes_no_value() {
    for value in ["maybe", "true"] {
        let argument = format!("--allow-internal-addresses={value}");
        let mut arguments = DIALING_COMMANDS[0].to_vec();
        arguments.push(&argument);
        assert_eq!(
            refusal(&arguments).kind(),
            ErrorKind::TooManyValues,
            "{value}"
        );
    }
}

/// Set only in the children that [`the_variable_sets_the_switch_the_way_the_flag_does`] starts.
const CHILD_MARKER: &str = "PIGEON_CLI_ARGS_TEST_CHILD";
/// The test the children run.
const CHILD_TEST: &str = "args::tests::the_setting_the_environment_gives";

/// The child side: prints what the command lines of [`DIALING_COMMANDS`] read under the variable
/// of its environment. It returns at once outside a child.
#[test]
fn the_setting_the_environment_gives() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    for line in DIALING_COMMANDS {
        match parse(line) {
            Ok(cli) => println!("setting={:?}", third_party_of(&cli.command)),
            Err(error) => println!("refused={:?}", error.kind()),
        }
    }
}

/// What the child prints for every command, with the variable set to `value` (unset for `None`).
fn lines_under(value: Option<&str>) -> Vec<String> {
    let mut variables = vec![(CHILD_MARKER, "1")];
    let mut removed = Vec::new();
    match value {
        Some(value) => variables.push(("PIGEON_ALLOW_INTERNAL_ADDRESSES", value)),
        None => removed.push("PIGEON_ALLOW_INTERNAL_ADDRESSES"),
    }
    let output = pigeon_test_support::child_test::run_child_test(CHILD_TEST, &variables, &removed);
    String::from_utf8_lossy(&output.stdout)
        .lines()
        // The harness starts the output of the test on the line of its name.
        .filter_map(|line| {
            let start = line.find("setting=").or_else(|| line.find("refused="))?;
            Some(line[start..].to_owned())
        })
        .collect()
}

#[test]
fn the_variable_sets_the_switch_the_way_the_flag_does() {
    for (value, expected) in [
        (None, "setting=PublicOnly"),
        (Some("true"), "setting=AdmitInternal"),
        (Some("false"), "setting=PublicOnly"),
    ] {
        let lines = lines_under(value);
        assert_eq!(lines.len(), DIALING_COMMANDS.len(), "{value:?}: {lines:?}");
        assert!(
            lines.iter().all(|line| line == expected),
            "{value:?}: {lines:?}"
        );
    }
}

#[test]
fn a_variable_that_is_not_a_truth_value_is_refused_for_every_command() {
    let lines = lines_under(Some("maybe"));
    assert_eq!(lines.len(), DIALING_COMMANDS.len(), "{lines:?}");
    assert!(
        lines.iter().all(|line| line == "refused=InvalidValue"),
        "{lines:?}"
    );
}

/// The help of the argument `id` of the command `name`.
fn help_of(name: &str, id: &str) -> String {
    let cli = Cli::command();
    let command = cli.find_subcommand(name).expect("the command is there");
    let argument = command
        .get_arguments()
        .find(|argument| argument.get_id() == id)
        .expect("the argument is there");
    argument.get_help().expect("it has a help").to_string()
}

#[test]
fn the_linking_commands_say_which_access_lists_are_refused_and_where_to_put_the_file() {
    for name in ["link-device", "approve-link"] {
        let help = help_of(name, "password_file");
        for part in [
            "on macOS a file whose access list (extended ACL) may give access to others, or cannot \
             be read, is refused",
            "a private folder of your own",
            "the administrator of this computer",
        ] {
            assert!(help.contains(part), "{name}: {help}");
        }
        assert!(!help.contains("chmod"), "{name}: {help}");
    }
}

#[test]
fn the_commands_about_networks_take_one_node_and_require_each_of_their_flags() {
    let listed = list_networks(&["list-networks", "--profile", "p", "--node", NODE]);
    assert_eq!(listed.profile.profile, path("p"));
    assert_eq!(listed.node, NODE);

    let whole = [
        "join-network",
        "--profile",
        "p",
        "--node",
        NODE,
        "--network",
        "6e31",
        "--member-file",
        "m",
    ];
    let joined = join_network(&whole);
    assert_eq!(joined.node, NODE);
    assert_eq!(joined.network.0, b"n1");
    assert_eq!(joined.member_file, path("m"));
    for flag in (1..whole.len()).step_by(2) {
        let left = [&whole[..flag], &whole[flag + 2..]].concat();
        let error = refusal(&left);
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument, "{left:?}");
        let twice = [&whole[..], &whole[flag..flag + 2]].concat();
        assert_eq!(refusal(&twice).kind(), ErrorKind::ArgumentConflict);
    }
}
