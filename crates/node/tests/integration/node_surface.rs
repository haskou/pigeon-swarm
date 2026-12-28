// SPDX-License-Identifier: AGPL-3.0-only
//! The command-line surface of the real `pigeon-node` binary stays byte-equal.
//!
//! `tests/integration/snapshots/node_surface.txt` holds, for the node and its `health`
//! subcommand, the long and short help, the `help <command>` form, the version, the
//! text and exit code of each refusal of the parser (value-parser error, repeated
//! single-valued flag, unknown flag), and, for every flag that reads an environment
//! variable, the outcome of `pigeon-node health` with that variable set to a value the
//! validation or the parser refuses. `health` validates the configuration before it reads
//! anything else, so a variable that reaches its flag shows as that flag's refusal; a
//! variable bound to the wrong flag, or to none, shows as another text. A change of the
//! surface (a flag, a default, an environment variable, a value name, a help line or an
//! error text) shows here as a changed section. To record the snapshot again on purpose,
//! run the test with `PIGEON_RECORD_NODE_SURFACE=1`.

use std::{
    fmt::Write as _,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
};

use clap::CommandFactory as _;
use pigeon_node::config::Config;

/// The recorded surface, one section per case (see [`section`]).
const SNAPSHOT: &str = include_str!("snapshots/node_surface.txt");
/// The line that ends every section of the snapshot.
const SECTION_END: &str = "--- end ---\n";
/// What the `clap` definition holds that no help text shows: groups, actions,
/// value counts, delimiters, global flags, value hints and value parsers.
const DEFINITION: &str = include_str!("snapshots/node_definition.txt");
/// The environment variable that records the snapshot instead of checking it;
/// the recording run always fails, so it cannot pass as a check.
const RECORD_VARIABLE: &str = "PIGEON_RECORD_NODE_SURFACE";

/// One run of the binary: the environment variables it is given, then its
/// arguments.
type Case = (Vec<(&'static str, &'static str)>, Vec<&'static str>);

/// The node with a clean environment: no `PIGEON_*` variable of the host, no
/// log filter, no colour.
fn node() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PIGEON_") {
            command.env_remove(name);
        }
    }
    command
        .env_remove("SSLKEYLOGFILE")
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    command
}

/// What the binary printed and returned for `case`, in the snapshot format.
fn section((environment, arguments): &Case) -> String {
    let mut command = node();
    command.envs(environment.iter().copied());
    let output = command.args(arguments).output().unwrap();
    let mut variables = String::new();
    for (name, value) in environment {
        let _ = write!(variables, "{name}={value} ");
    }
    format!(
        "=== {variables}pigeon-node {}\nexit: {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n{SECTION_END}",
        arguments.join(" "),
        output
            .status
            .code()
            .map_or("signal".to_owned(), |code| code.to_string()),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

/// A case without environment variables.
fn args(arguments: &[&'static str]) -> Case {
    (Vec::new(), arguments.to_vec())
}

/// The help, version and usage cases.
fn help_cases() -> Vec<Case> {
    [
        &["--help"][..],
        &["-h"],
        &["--version"],
        &["-V"],
        &["help"],
        &["help", "help"],
        &["help", "health"],
        &["help", "operator-key"],
        &["health", "--help"],
        &["health", "-h"],
        &["operator-key"],
        &["operator-key", "--help"],
        &["operator-key", "create", "--help"],
        &["operator-key", "unknown"],
        &["help", "invitation"],
        &["invitation"],
        &["invitation", "--help"],
        &["invitation", "create", "--help"],
        &["unknown-command"],
        &["--unknown-flag"],
        &["health", "--unknown-flag"],
        &["--replicate"],
        &["--linking-unknown-flag", "1"],
    ]
    .into_iter()
    .map(args)
    .collect()
}

/// Values the parser refuses, one per value parser, and the shapes of a
/// repeated or incomplete flag.
fn parser_refusals() -> Vec<Case> {
    const PEER_WITHOUT_ID: &str = "/ip4/10.0.0.1/tcp/1";
    [
        &["--max-total-bytes", "soon"][..],
        &["--max-total-bytes", "-1"],
        &["--max-total-bytes", "18446744073709551616"],
        &["--max-blobs-per-mailbox", "4294967296"],
        &["--max-challenges", "-1"],
        &["--max-parked-request-buckets", "4294967296"],
        &["--max-parked-request-buckets", "many"],
        &["--max-streams-per-connection", "0"],
        &["--max-streams-per-connection", "100"],
        &["--ipv4-prefix-bits", "256"],
        &["--ipv6-prefix-bits", "x"],
        &["--requests-per-second", "0"],
        &["--request-burst", "0"],
        &["--request-burst", "many"],
        &["--max-mailboxes", "-1"],
        &["--max-identities", "x"],
        &["--intro-budget-bytes", "x"],
        &["--intro-expiry-days", "x"],
        &["--put-replay-window-secs", "x"],
        &["--listen", "not-an-address"],
        &["--listen"],
        &["--peer", PEER_WITHOUT_ID],
        &["--peer", "not-an-address"],
        &["--data-dir", "a", "--data-dir", "b"],
        &["--max-total-bytes", "1", "--max-total-bytes", "2"],
        &["--mailbox-admission", "yes"],
        &["--mailbox-prefix-divisor", "x"],
        &["--allow-new-identities=maybe"],
        &["health", "--status-max-age-secs", "x"],
    ]
    .into_iter()
    .map(args)
    .collect()
}

/// Every flag that reads an environment variable: the variable and a value
/// that the parser or the start-up validation refuses.
const ENVIRONMENT_REFUSALS: [(&str, &str); 100] = [
    ("PIGEON_LISTEN", "not-an-address"),
    ("PIGEON_MAX_CLOCK_SKEW_SECS", "59"),
    ("PIGEON_MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY", "0"),
    ("PIGEON_MAX_HANDLE_ACCOUNTS_PER_NAME_KEY", "0"),
    ("PIGEON_MAX_HANDLE_RECORDS_PER_ACCOUNT", "183"),
    ("PIGEON_MAX_HANDLE_SHARE_PERCENT", "51"),
    ("PIGEON_RESERVED_HANDLE_NAMES", "Not-Canonical"),
    ("PIGEON_PEERS", "/ip4/10.0.0.1/tcp/1"),
    ("PIGEON_MAX_TOTAL_BYTES", "0"),
    ("PIGEON_MAX_BLOBS_PER_MAILBOX", "0"),
    ("PIGEON_PRIVATE_NETWORKS", "0A"),
    ("PIGEON_PRIVATE_LISTEN", "0a=/ip4/127.0.0.1/tcp/1"),
    ("PIGEON_PRIVATE_PEERS", "0a=/ip4/127.0.0.1/tcp/1"),
    ("PIGEON_PRIVATE_MAX_INCOMING_CONNECTIONS", "-1"),
    ("PIGEON_REDIAL_SECS", "0"),
    ("PIGEON_REQUEST_TIMEOUT_SECS", "0"),
    ("PIGEON_IDLE_TIMEOUT_SECS", "0"),
    ("PIGEON_CHALLENGE_TTL_SECS", "301"),
    ("PIGEON_MAX_CHALLENGES", "0"),
    ("PIGEON_MAX_CHALLENGES_PER_PEER", "0"),
    ("PIGEON_MAX_CHALLENGES_PER_PREFIX", "0"),
    ("PIGEON_MAX_INCOMING_CONNECTIONS", "0"),
    ("PIGEON_MAX_NOTIFY_STREAMS", "0"),
    ("PIGEON_MAX_PARKED_REQUEST_BUCKETS", "0"),
    ("PIGEON_MAX_PENDING_INCOMING", "0"),
    ("PIGEON_MAX_PENDING_QUIC_INCOMING", "64"),
    ("PIGEON_MAX_WAITING_QUIC_INCOMING", "0"),
    ("PIGEON_MAX_CONNECTIONS_PER_PEER", "0"),
    ("PIGEON_MAX_INCOMING_PER_PREFIX", "0"),
    ("PIGEON_MAX_STREAMS_PER_CONNECTION", "100"),
    ("PIGEON_IPV4_PREFIX_BITS", "0"),
    ("PIGEON_IPV6_PREFIX_BITS", "0"),
    ("PIGEON_REQUESTS_PER_SECOND", "0"),
    ("PIGEON_REQUEST_BURST", "0"),
    ("PIGEON_MAILBOX_ADMISSION", "yes"),
    ("PIGEON_MAILBOX_ADMISSION", "token"),
    ("PIGEON_MAILBOX_PREFIX_DIVISOR", "1"),
    ("PIGEON_MAX_MAILBOXES", "5"),
    ("PIGEON_ALLOW_NEW_IDENTITIES", "true"),
    ("PIGEON_MAX_IDENTITIES", "5"),
    ("PIGEON_PRIVATE_MAX_MAILBOXES", "zz"),
    ("PIGEON_PREKEY_REQUESTER_PER_HOUR", "0"),
    ("PIGEON_PREKEY_REQUESTER_BURST", "0"),
    ("PIGEON_PREKEY_TARGET_PER_HOUR", "0"),
    ("PIGEON_MAX_ONE_TIME_PREKEYS_PER_DEVICE", "0"),
    ("PIGEON_INTRO_BUDGET_BYTES", "1"),
    ("PIGEON_INTRO_LINKING_RESERVE_BYTES", "1"),
    ("PIGEON_INTRO_EXPIRY_DAYS", "0"),
    ("PIGEON_INTRO_EXPIRY_SWEEP_SECS", "1"),
    ("PIGEON_INTRO_REQUESTER_PER_HOUR", "0"),
    ("PIGEON_INTRO_REQUESTER_BURST", "0"),
    ("PIGEON_INTRO_TARGET_PER_HOUR", "0"),
    ("PIGEON_INTRO_PREFIX_PER_HOUR", "0"),
    ("PIGEON_INTRO_PREFIX_BURST", "0"),
    ("PIGEON_INTRO_PREFIX_QUEUE_DIVISOR", "1"),
    ("PIGEON_LINKING_PUBLISH_PER_HOUR", "0"),
    ("PIGEON_LINKING_PUBLISH_BURST", "0"),
    ("PIGEON_PUT_REPLAY_WINDOW_SECS", "0"),
    ("PIGEON_MAX_CONCURRENT_RECORD_VERIFICATIONS", "0"),
    ("PIGEON_MAX_QUEUED_RECORD_VERIFICATIONS", "0"),
    ("PIGEON_MAX_DIRECTORY_JOBS", "0"),
    ("PIGEON_MAX_CONCURRENT_PUBLISHES_PER_PREFIX", "0"),
    ("PIGEON_MAX_MAILBOX_REGISTER_JOBS", "0"),
    ("PIGEON_MAX_MAILBOX_WRITE_JOBS", "0"),
    ("PIGEON_MAX_MAILBOX_READ_JOBS", "0"),
    ("PIGEON_MAILBOX_READ_BUDGET_MIB", "0"),
    ("PIGEON_MAILBOX_RESPONSE_BUDGET_MIB", "1"),
    ("PIGEON_DIRECTORY_READ_BUDGET_MIB", "0"),
    ("PIGEON_DIRECTORY_RESPONSE_BUDGET_MIB", "0"),
    ("PIGEON_REGISTER_BURST_PER_PREFIX", "0"),
    ("PIGEON_REGISTERS_PER_HOUR_PER_PREFIX", "0"),
    ("PIGEON_MAX_PENDING_PER_PREFIX", "0"),
    ("PIGEON_MAX_PENDING_PER_IPV6_48", "16"),
    ("PIGEON_MAX_INCOMING_PER_IPV6_48", "15"),
    ("PIGEON_MAX_PENDING_PER_IPV6_32", "7"),
    ("PIGEON_MAX_INCOMING_PER_IPV6_32", "129"),
    ("PIGEON_PEER_RESERVED_SLOTS", "16"),
    ("PIGEON_HANDSHAKE_TIMEOUT_SECS", "1"),
    ("PIGEON_PORT_RANGE_START", "1023"),
    ("PIGEON_PORT_RANGE_END", "65536"),
    ("PIGEON_ACCEPTED_POW_DIFFICULTY", "27"),
    ("PIGEON_PROOF_DEADLINE_SECS", "31"),
    ("PIGEON_PEER_CACHE_ENTRIES", "255"),
    ("PIGEON_ALLOW_INTERNAL_ADDRESSES", "maybe"),
    ("PIGEON_RELAY_SERVER", "maybe"),
    ("PIGEON_MAX_RELAY_RESERVATIONS", "65"),
    ("PIGEON_MAX_RELAY_CIRCUITS", "0"),
    ("PIGEON_PUBLIC_ADDRESS", "/ip4/10.0.0.7/tcp/4001"),
    ("PIGEON_RELAYS", "9"),
    ("PIGEON_DATA_PLANE_STORE_CAP", "1048575"),
    ("PIGEON_DATA_PLANE_BLOCK_KIB", "65"),
    ("PIGEON_MEMBER_FORWARDING", "maybe"),
    ("PIGEON_MAX_FORWARDED_PATHS", "129"),
    ("PIGEON_FORWARDED_GIB_PER_DAY", "0"),
    ("PIGEON_DATA_PLANE_SERVE_GIB_PER_DAY", "131073"),
    ("PIGEON_STATUS_INTERVAL_SECS", "0"),
    ("PIGEON_STATUS_MAX_AGE_SECS", "1"),
    ("PIGEON_MAX_TOTAL_BYTES", "soon"),
    ("PIGEON_MAX_CHALLENGES", "-1"),
    ("PIGEON_IPV4_PREFIX_BITS", "256"),
];

/// `PIGEON_DATA_DIR` is checked by
/// `health::reads_the_data_directory_from_the_environment_like_the_image_does`,
/// `PIGEON_OPERATOR_KEY_FILE` by `operator_key::the_operator_key_variable_names_the_file` and
/// `PIGEON_INVITATION_FILE` by
/// `invitation_intake_process::an_invitation_given_as_the_value_is_refused_and_never_shown`: none
/// has a start-up refusal to show here, where only `health` runs.
const ENVIRONMENT_CASES_ELSEWHERE: [&str; 3] = [
    "PIGEON_DATA_DIR",
    "PIGEON_OPERATOR_KEY_FILE",
    "PIGEON_INVITATION_FILE",
];

/// The environment cases: each variable alone with a refused value, a list
/// variable split at its commas, and a flag that wins over its variable.
fn environment_cases() -> Vec<Case> {
    let mut cases: Vec<Case> = ENVIRONMENT_REFUSALS
        .iter()
        .map(|pair| (vec![*pair], vec!["health"]))
        .collect();
    cases.push((
        vec![("PIGEON_LISTEN", "/ip4/127.0.0.1/tcp/1,not-an-address")],
        vec!["health"],
    ));
    cases.push((
        vec![(
            "PIGEON_PEERS",
            "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA,/ip4/10.0.0.1/tcp/1",
        )],
        vec!["health"],
    ));
    cases.push((
        vec![("PIGEON_PRIVATE_MAX_MAILBOXES", "70=1,zz")],
        vec!["--private-network", "70", "health"],
    ));
    cases.push((
        vec![("PIGEON_MAX_TOTAL_BYTES", "0")],
        vec!["--max-total-bytes", "5", "health"],
    ));
    cases.push((
        vec![("PIGEON_STATUS_INTERVAL_SECS", "0")],
        vec!["--status-interval-secs", "5", "health"],
    ));
    cases
}

/// Every case of the snapshot.
fn cases() -> Vec<Case> {
    let mut cases = help_cases();
    cases.extend(parser_refusals());
    cases.extend(environment_cases());
    cases
}

/// Where the snapshot lives, relative to the package root: cargo runs an
/// integration test with the package root as its working directory.
fn snapshot_path() -> PathBuf {
    PathBuf::from("tests/integration/snapshots/node_surface.txt")
}

#[test]
fn the_node_command_line_surface_is_byte_equal_to_the_recorded_snapshot() {
    let cases = cases();
    let actual: Vec<String> = cases.iter().map(section).collect();
    if std::env::var_os(RECORD_VARIABLE).is_some() {
        fs::write(snapshot_path(), actual.concat()).expect("cannot record the snapshot");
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
            "the surface changed for `pigeon-node {}` with {:?}",
            case.1.join(" "),
            case.0
        );
    }
}

#[test]
fn the_snapshot_ends_with_a_complete_section() {
    assert!(SNAPSHOT.ends_with(SECTION_END));
}

#[test]
fn every_environment_variable_of_the_help_has_a_case() {
    let output = node().arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&output.stdout);
    let mut named: Vec<&str> = help
        .split("[env: ")
        .skip(1)
        .filter_map(|rest| rest.split(['=', ']']).next())
        .collect();
    named.sort_unstable();
    named.dedup();
    assert!(named.len() >= 40, "{named:?}");
    for variable in named {
        let covered = ENVIRONMENT_REFUSALS
            .iter()
            .any(|(name, _)| *name == variable)
            || ENVIRONMENT_CASES_ELSEWHERE.contains(&variable);
        assert!(covered, "{variable} has no refusal case");
    }
}

#[test]
fn no_flag_reads_a_variable_the_help_does_not_name() {
    // A variable named after a flag but without the `PIGEON_` prefix must
    // change nothing.
    let plain = node().args(["health"]).output().unwrap();
    let mut polluted = node();
    for name in [
        "MAX_TOTAL_BYTES",
        "DATA_DIR",
        "LISTEN",
        "PEERS",
        "REDIAL_SECS",
    ] {
        polluted.env(name, "0");
    }
    let polluted = polluted.arg("health").output().unwrap();
    assert_eq!(plain.status.code(), polluted.status.code());
    assert_eq!(plain.stderr, polluted.stderr);
}

/// One command of the definition and its subcommands, one block per command:
/// the settings of the command, its groups, then every argument in order with
/// everything the definition says about it.
fn describe(command: &clap::Command, out: &mut String) {
    let _ = writeln!(
        out,
        "== command {} version={:?} about={:?} long_about={:?} subcommand_required={} \
         arg_required_else_help={}",
        command.get_name(),
        command.get_version(),
        command.get_about().map(ToString::to_string),
        command.get_long_about().map(ToString::to_string),
        command.is_subcommand_required_set(),
        command.is_arg_required_else_help_set(),
    );
    for group in command.get_groups() {
        // `is_multiple` wants a mutable group; a copy keeps the definition untouched.
        let mut group = group.clone();
        let multiple = group.is_multiple();
        let _ = writeln!(
            out,
            "group {} multiple={} required={} args={:?}",
            group.get_id(),
            multiple,
            group.is_required_set(),
            group
                .get_args()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        );
    }
    // Only the relative order of the arguments is behaviour (it is the order of
    // the help); the absolute numbers differ between the derive and the builder.
    let mut display_orders: Vec<usize> = command
        .get_arguments()
        .map(clap::Arg::get_display_order)
        .collect();
    display_orders.sort_unstable();
    display_orders.dedup();
    for argument in command.get_arguments() {
        let order_rank =
            display_orders.partition_point(|order| *order < argument.get_display_order());
        let _ = writeln!(
            out,
            "arg {} long={:?} short={:?} value_names={:?} env={:?} defaults={:?} action={:?} \
             num_args={:?} delimiter={:?} global={} required={} hint={:?} parser={:?} \
             help={:?} long_help={:?} hidden={} order_rank={}",
            argument.get_id(),
            argument.get_long(),
            argument.get_short(),
            argument
                .get_value_names()
                .map(|names| names.iter().map(ToString::to_string).collect::<Vec<_>>()),
            argument.get_env(),
            argument.get_default_values(),
            argument.get_action(),
            argument.get_num_args(),
            argument.get_value_delimiter(),
            argument.is_global_set(),
            argument.is_required_set(),
            argument.get_value_hint(),
            argument.get_value_parser(),
            argument.get_help().map(ToString::to_string),
            argument.get_long_help().map(ToString::to_string),
            argument.is_hide_set(),
            order_rank,
        );
    }
    for subcommand in command.get_subcommands() {
        describe(subcommand, out);
    }
}

#[test]
fn the_clap_definition_is_equal_to_the_recorded_metadata() {
    let mut command = Config::command();
    command.build();
    let mut actual = String::new();
    describe(&command, &mut actual);
    if std::env::var_os(RECORD_VARIABLE).is_some() {
        fs::write("tests/integration/snapshots/node_definition.txt", &actual)
            .expect("cannot record the definition");
        panic!("definition recorded, rerun without {RECORD_VARIABLE}");
    }
    assert_eq!(DEFINITION, actual);
}
