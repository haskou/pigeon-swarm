// SPDX-License-Identifier: AGPL-3.0-only
//! The command-line surface of the real binary stays byte-equal.
//!
//! `tests/it/snapshots/cli_surface.txt` holds, for every command and subcommand,
//! the long help, the short help, the `help <command>` form, the version and the
//! text and exit code of each refusal (missing required flag, value-parser
//! error, repeated single-valued flag, unknown flag). The snapshot was recorded
//! on the `clap` derive definition, before it was rewritten with the builder
//! API; a change of the surface (a flag, a default, a value name, a help line
//! or an error text) shows here as a changed section. To record the snapshot
//! again on purpose, run the test with `PIGEON_RECORD_CLI_SURFACE=1`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_test_support::files;

use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

/// The recorded surface, one section per case (see [`section`]).
const SNAPSHOT: &str = include_str!("snapshots/cli_surface.txt");
/// The line that ends every section of the snapshot.
const SECTION_END: &str = "--- end ---\n";
/// The environment variable that records the snapshot instead of checking it;
/// the recording run always fails, so it cannot pass as a check.
const RECORD_VARIABLE: &str = "PIGEON_RECORD_CLI_SURFACE";

const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// The commands whose surface the snapshot holds in full: the first six, the
/// two that read a safety number, which no argument may carry, the three of
/// flow F07 (`revoke-device` takes no password, key or fingerprint argument, and
/// `publish-device-list` takes only the profile, the node, the network and the password file),
/// `forget-key-store-attempts`, which takes only the profile path, and the two that bound the
/// history (`delete-history` takes a card by `--to`, `history-retention` a count or `--off`), and
/// `node-id`, which takes one `name:port` and no flag, `accept-invitation`, whose invitation is
/// a path or `-` and never text, and `resend-first-publication`, which takes the profile and at
/// most another address of the node, and no seed, device or password argument, and
/// `contact-devices`, which takes an account, a kind and a number, and `end-network` and
/// `use-network`, which take one network and no node.
const COMMANDS: [&str; 22] = [
    "send",
    "resend",
    "receive",
    "create-identity",
    "recover",
    "answer-change",
    "verify",
    "reconfirm",
    "devices",
    "contact-devices",
    "revoke-device",
    "publish-device-list",
    "forget-key-store-attempts",
    "delete-history",
    "history-retention",
    "node-id",
    "accept-invitation",
    "resend-first-publication",
    "list-networks",
    "join-network",
    "end-network",
    "use-network",
];

/// An account id, as `receive` prints it.
const ACCOUNT: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// A safety number in the grouped form, as a user would paste it.
const NUMBER: &str = "12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command
        .env_remove("SSLKEYLOGFILE")
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    command
}

/// What the binary printed and returned for `args`, in the snapshot format.
fn section(args: &[&str]) -> String {
    let output = cli().args(args).output().expect("cannot start pigeon-cli");
    format!(
        "=== pigeon-cli {}\nexit: {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n{SECTION_END}",
        args.join(" "),
        output
            .status
            .code()
            .map_or("signal".to_owned(), |code| code.to_string()),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

/// The refusals of `send`.
fn send_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "send",
            "--profile",
            "p",
            "--network",
            "zz",
            "--to",
            "c",
            "--node",
            NODE_ADDRESS,
        ],
        vec![
            "send",
            "--profile",
            "p",
            "--network",
            "abc",
            "--to",
            "c",
            "--node",
            NODE_ADDRESS,
        ],
        vec![
            "send",
            "--profile",
            "p",
            "--network",
            "",
            "--to",
            "c",
            "--node",
            NODE_ADDRESS,
        ],
        vec![
            "send",
            "--profile",
            "p",
            "--network",
            "70",
            "--network",
            "71",
            "--to",
            "c",
            "--node",
            NODE_ADDRESS,
        ],
        vec!["send", "--profile", "p", "--network", "70", "--to", "c"],
        vec![
            "send",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--to",
            "c",
        ],
        vec![
            "send",
            "--profile",
            "",
            "--network",
            "70",
            "--to",
            "c",
            "--node",
            NODE_ADDRESS,
        ],
    ]
}

/// The refusals of `receive`.
fn receive_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--card-out",
            "c",
            "--timeout-secs",
            "soon",
        ],
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--card-out",
            "c",
            "--timeout-secs",
            "-1",
        ],
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--card-out",
            "c",
            "--timeout-secs",
            "18446744073709551616",
        ],
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "xyz",
            "--card-out",
            "c",
        ],
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
        ],
        vec![
            "receive",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--card-out",
            "c",
            "--expect-stdin=yes",
        ],
    ]
}

/// The refusals of `create-identity`.
fn create_identity_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "create-identity",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "0g",
        ],
        vec!["create-identity", "--profile", "p", "--node", NODE_ADDRESS],
        vec![
            "create-identity",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--one-time-prekeys",
            "many",
        ],
        vec![
            "create-identity",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
        ],
        vec!["create-identity", "--node", NODE_ADDRESS, "--network", "70"],
    ]
}

/// The refusals of `recover`.
fn recover_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec![
            "recover",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
        ],
        vec!["recover", "--profile", "p"],
        vec![
            "recover",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--one-time-prekeys",
            "-3",
        ],
        vec![
            "recover",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--password-file",
        ],
        vec![
            "recover",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--finish",
            "--give-up",
        ],
        vec![
            "recover",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--give-up=yes",
        ],
    ]
}

/// The refusals of `answer-change`.
fn answer_change_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec!["answer-change", "--profile", "p", "--answer", "mine"],
        vec!["answer-change", "--profile", "p", "--change", "1"],
        vec![
            "answer-change",
            "--profile",
            "p",
            "--change",
            "1",
            "--answer",
            "dismiss",
        ],
        vec![
            "answer-change",
            "--profile",
            "p",
            "--change",
            "one",
            "--answer",
            "mine",
        ],
    ]
}

/// The refusals of `verify` and `reconfirm`: no flag and no positional value
/// takes the number, and both need a profile and a card.
fn trust_refusals() -> Vec<Vec<&'static str>> {
    let mut refusals = Vec::new();
    for command in ["verify", "reconfirm"] {
        refusals.push(vec![command, "--profile", "p"]);
        refusals.push(vec![command, "--card", "c"]);
        refusals.push(vec![
            command,
            "--profile",
            "p",
            "--card",
            "c",
            "--number",
            NUMBER,
        ]);
        refusals.push(vec![command, "--profile", "p", "--card", "c", NUMBER]);
    }
    refusals
}

/// The refusals of `revoke-device`: a missing flag and a device id outside 1 to
/// 127, which the parser refuses before any profile or node is touched.
fn revoke_device_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec!["revoke-device", "--profile", "p", "--node", NODE_ADDRESS],
        vec!["revoke-device", "--profile", "p", "--device", "1"],
        vec![
            "revoke-device",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--device",
            "0",
        ],
        vec![
            "revoke-device",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--device",
            "128",
        ],
        vec![
            "revoke-device",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--device",
            "1",
            "--password",
            "x",
        ],
    ]
}

/// The refusals of `publish-device-list`: a missing flag, the network among them (no network is
/// taken by default), and the arguments it must not take (a device, a key, a fingerprint, a
/// password), which the parser refuses before any profile or node is touched.
fn publish_device_list_refusals() -> Vec<Vec<&'static str>> {
    let whole = [
        "publish-device-list",
        "--profile",
        "p",
        "--node",
        NODE_ADDRESS,
        "--network",
        "70",
    ];
    let mut refused = vec![
        whole[..5].to_vec(),
        [&whole[..3], &whole[5..]].concat(),
        [&whole[..1], &whole[3..]].concat(),
    ];
    for extra in [
        ["--device", "1"],
        ["--fingerprint", "AAAA-AAAA-AAAA-AAAA"],
        ["--password", "x"],
    ] {
        refused.push([&whole[..], &extra[..]].concat());
    }
    refused
}

/// The refusals of `forget-key-store-attempts`: no flag gives the confirmation, a
/// password or a node, and the parser refuses each before any file is touched.
fn forget_key_store_attempts_refusals() -> Vec<Vec<&'static str>> {
    let command = "forget-key-store-attempts";
    vec![
        vec![command, "--profile", "p", "--yes"],
        vec![command, "--profile", "p", "--password-file", "f"],
        vec![command, "--profile", "p", "--node", NODE_ADDRESS],
        vec![command, "--profile", "p", "--profile", "q"],
    ]
}

/// The refusals of `delete-history` and `history-retention`.
fn history_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec!["delete-history", "--profile", "p"],
        vec!["delete-history", "--profile", "p", "--card", "c"],
        vec!["history-retention", "--profile", "p"],
        vec!["history-retention", "--profile", "p", "--keep", "99"],
        vec!["history-retention", "--profile", "p", "--keep", "100001"],
        vec!["history-retention", "--profile", "p", "--keep", "many"],
        vec![
            "history-retention",
            "--profile",
            "p",
            "--keep",
            "100",
            "--off",
        ],
    ]
}

/// The refusals of `contact-devices`: no account, an account of another length, a kind with no
/// line, and one of `--got-it` and `--count` without the other.
fn contact_devices_refusals() -> Vec<Vec<&'static str>> {
    let with = |more: &[&'static str]| {
        let mut args = vec!["contact-devices", "--profile", "p", "--account", ACCOUNT];
        args.extend(more);
        args
    };
    vec![
        vec!["contact-devices", "--profile", "p"],
        vec!["contact-devices", "--profile", "p", "--account", "a1a1"],
        with(&["--got-it", "renamed", "--count", "1"]),
        with(&["--got-it", "removed"]),
        with(&["--count", "1"]),
        with(&["--got-it", "removed", "--count", "one"]),
    ]
}

/// The refusals of `node-id`: the grammar of the typed address, a second address and the flags
/// that other commands take.
fn node_id_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec!["node-id", "node.example.org"],
        vec!["node-id", "node.example.org:0"],
        vec!["node-id", "a.example.org:1", "b.example.org:2"],
        vec!["node-id", "a.example.org:1", "--peer", NODE_ADDRESS],
        vec!["node-id", "a.example.org:1", "--profile", "p"],
    ]
}

/// The refusals of `resend-first-publication`.
fn resend_first_publication_refusals() -> Vec<Vec<&'static str>> {
    vec![
        vec!["resend-first-publication"],
        vec!["resend-first-publication", "--profile", "p", "--seed", "x"],
        vec![
            "resend-first-publication",
            "--profile",
            "p",
            "--device",
            "1",
        ],
        vec!["resend-first-publication", "--profile", "p", "--node"],
        vec![
            "resend-first-publication",
            "--profile",
            "p",
            "--node",
            NODE_ADDRESS,
            "--node",
            NODE_ADDRESS,
        ],
    ]
}

/// The refusals of `list-networks` and `join-network`: a missing flag, an id that is no
/// hexadecimal, and a flag that the command does not have.
fn network_refusals() -> Vec<Vec<&'static str>> {
    let join = [
        "join-network",
        "--profile",
        "p",
        "--node",
        NODE_ADDRESS,
        "--network",
        "70",
        "--member-file",
        "m",
    ];
    vec![
        vec!["list-networks", "--profile", "p"],
        vec!["list-networks", "--node", NODE_ADDRESS],
        [&["list-networks"], &join[1..7]].concat(),
        join[..7].to_vec(),
        [&join[..5], &join[7..]].concat(),
        [&join[..6], &["public"], &join[7..]].concat(),
    ]
}

/// The refusals of `end-network` and `use-network`: no network, a network that is not hexadecimal,
/// a node, and the switch of the first given to the second.
fn network_use_refusals() -> Vec<Vec<&'static str>> {
    let of = |command: &'static str| {
        [
            vec![command, "--profile", "p"],
            vec![command, "--profile", "p", "--network", "family"],
            vec![
                command,
                "--profile",
                "p",
                "--network",
                "70",
                "--node",
                NODE_ADDRESS,
            ],
        ]
    };
    let switch = vec![
        "use-network",
        "--profile",
        "p",
        "--network",
        "70",
        "--even-if-revocation-waits",
    ];
    let mut cases = [of("end-network"), of("use-network")].concat();
    cases.push(switch);
    cases
}

/// Every case of the snapshot: the arguments of one run of the binary.
fn cases() -> Vec<Vec<&'static str>> {
    let mut cases: Vec<Vec<&'static str>> = vec![
        vec![],
        vec!["--help"],
        vec!["-h"],
        vec!["--version"],
        vec!["-V"],
        vec!["help"],
        vec!["help", "help"],
        vec!["unknown-command"],
        vec!["--unknown-flag"],
    ];
    for command in COMMANDS {
        cases.push(vec![command]);
        cases.push(vec![command, "--help"]);
        cases.push(vec![command, "-h"]);
        cases.push(vec!["help", command]);
        cases.push(vec![command, "--unknown-flag"]);
    }
    cases.extend(send_refusals());
    cases.extend(receive_refusals());
    cases.extend(create_identity_refusals());
    cases.extend(recover_refusals());
    cases.extend(answer_change_refusals());
    cases.extend(trust_refusals());
    cases.extend(revoke_device_refusals());
    cases.extend(publish_device_list_refusals());
    cases.extend(forget_key_store_attempts_refusals());
    cases.extend(history_refusals());
    cases.extend(contact_devices_refusals());
    cases.extend(node_id_refusals());
    cases.extend(resend_first_publication_refusals());
    cases.extend(network_refusals());
    cases.extend(network_use_refusals());
    cases
}

/// Where the snapshot lives, relative to the package root: cargo runs an
/// integration test with the package root as its working directory.
fn snapshot_path() -> PathBuf {
    PathBuf::from("tests/it/snapshots/cli_surface.txt")
}

#[test]
fn the_command_line_surface_is_byte_equal_to_the_recorded_snapshot() {
    let cases = cases();
    let actual: Vec<String> = cases.iter().map(|args| section(args)).collect();
    if std::env::var_os(RECORD_VARIABLE).is_some() {
        files::write(snapshot_path(), actual.concat()).expect("cannot record the snapshot");
        // Never green: a run with the variable set must not pass as a check.
        panic!("snapshot recorded, rerun without {RECORD_VARIABLE}");
    }
    let recorded: Vec<&str> = SNAPSHOT.split_inclusive(SECTION_END).collect();
    assert_eq!(
        recorded.len(),
        actual.len(),
        "the snapshot has {} sections and the test runs {} cases",
        recorded.len(),
        actual.len()
    );
    for (case, (expected, actual)) in cases.iter().zip(recorded.iter().zip(&actual)) {
        assert_eq!(
            expected,
            actual,
            "the surface changed for `pigeon-cli {}`",
            case.join(" ")
        );
    }
}

#[test]
fn the_snapshot_ends_with_a_complete_section() {
    assert!(SNAPSHOT.ends_with(SECTION_END));
}

#[test]
fn the_snapshot_has_a_section_for_every_command_help() {
    for command in COMMANDS {
        let header = format!("=== pigeon-cli {command} --help\nexit: 0\n");
        assert!(
            SNAPSHOT.contains(&header),
            "no help section for `{command}`"
        );
    }
}

#[test]
fn no_flag_reads_an_environment_variable() {
    // The program binds no flag to the environment: the password, the seed,
    // the message and the safety number never travel there (module docs of
    // `args`). A variable named after any flag, or after the number, must
    // change nothing.
    const NAMES: [&str; 19] = [
        "PROFILE",
        "PASSWORD_FILE",
        "NODE",
        "NETWORK",
        "TO",
        "CARD_OUT",
        "TIMEOUT_SECS",
        "EXPECT_STDIN",
        "ONE_TIME_PREKEYS",
        "PIGEON_PROFILE",
        "PIGEON_NODE",
        "PIGEON_NETWORK",
        "PIGEON_PASSWORD",
        "PIGEON_SEED",
        "CARD",
        "NUMBER",
        "SAFETY_NUMBER",
        "PIGEON_NUMBER",
        "PIGEON_SAFETY_NUMBER",
    ];
    for command in COMMANDS {
        let plain = cli().arg(command).output().unwrap();
        let mut with_environment = cli();
        for name in NAMES {
            with_environment.env(name, "70");
        }
        let polluted = with_environment.arg(command).output().unwrap();
        assert_eq!(plain.status.code(), Some(2), "`{command}` must refuse");
        assert_eq!(
            plain.stderr, polluted.stderr,
            "`{command}` reads one of the variables {NAMES:?}"
        );
    }
}

#[test]
fn verify_and_reconfirm_take_no_number_argument_and_no_env_var() {
    // The help of each lists the profile, the password file and the card, and
    // nothing that could carry the number; the snapshot holds the full text.
    for command in ["verify", "reconfirm"] {
        let help = cli().args([command, "--help"]).output().unwrap();
        let text = String::from_utf8(help.stdout).unwrap();
        let flags: std::collections::BTreeSet<&str> = text
            .split_whitespace()
            .filter(|word| {
                word.starts_with("--")
                    && word
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            })
            .collect();
        assert_eq!(
            flags,
            std::collections::BTreeSet::from([
                "--allow-internal-addresses",
                "--card",
                "--help",
                "--password-file",
                "--profile"
            ]),
            "{command}"
        );
        // The one variable of the program is the switch of internal addresses; nothing that could
        // carry the number.
        assert_eq!(text.to_lowercase().matches("env:").count(), 1, "{text}");
        assert!(
            text.contains("[env: PIGEON_ALLOW_INTERNAL_ADDRESSES="),
            "{text}"
        );
        for refused in [
            vec![command, "--profile", "p", "--card", "c", "--number", NUMBER],
            vec![command, "--profile", "p", "--card", "c", NUMBER],
        ] {
            let output = cli().args(&refused).output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{refused:?}");
            assert!(output.stdout.is_empty(), "{refused:?}");
        }
    }
}

#[test]
fn verify_and_reconfirm_of_a_missing_profile_exit_1_and_print_nothing() {
    use std::io::Write as _;
    for command in ["verify", "reconfirm"] {
        let mut child = cli()
            .args([
                command,
                "--profile",
                "/nonexistent/missing.profile",
                "--card",
                "/nonexistent/missing.card",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The refusal may come before the pipe is read: a closed pipe is fine.
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("a password line\n{NUMBER}\n").as_bytes());
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{command}");
        assert!(
            output.stdout.is_empty(),
            "{command}: nothing on standard output"
        );
    }
}

#[test]
fn a_refusal_never_echoes_standard_input() {
    use std::io::Write as _;
    const SECRET: &str = "correct horse battery staple";
    let mut child = cli()
        .args(["recover", "--profile", "p"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The refusal may come before the pipe is read: a closed pipe is fine.
    let _ = child.stdin.take().unwrap().write_all(SECRET.as_bytes());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let printed = [output.stdout, output.stderr].concat();
    assert!(!String::from_utf8_lossy(&printed).contains(SECRET));
}
