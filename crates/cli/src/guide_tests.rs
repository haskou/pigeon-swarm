// SPDX-License-Identifier: AGPL-3.0-only
//! The user guide page `docs/guide/cli.md` stays in step with the command line.
//!
//! The expected content is derived from the `clap` definition in [`crate::args`]:
//! one section per command listing its long flags, plus the global options.
//! A command or flag that the page does not document fails the test, and so
//! does a flag the page documents but the program does not have.

use std::{collections::BTreeSet, fs, path::PathBuf};

use clap::CommandFactory as _;
use pigeon_sdk::{MAX_INVITATION_TEXT_BYTES, error::TransportError};

use crate::{
    args::Cli,
    commands::{CommandError, NODES_REMOVED, NODES_REPLACED, NODES_STORED},
};

/// Heading (without `## `) of the section for the options of the whole program.
const GLOBAL_HEADING: &str = "Global options";

/// What the guide must say about one part of the command line.
struct Expected {
    /// The section heading, without `## ` and without backticks.
    heading: String,
    /// The long flags the section must document, with their `--` prefix.
    flags: BTreeSet<String>,
}

/// The long flags of `command`. The program itself (`whole_program`) lists all of them; a command
/// leaves out `--help` and the global flags, which the section of the global options documents
/// once.
fn long_flags(command: &clap::Command, whole_program: bool) -> BTreeSet<String> {
    command
        .get_arguments()
        .filter(|argument| {
            whole_program || (argument.get_id() != "help" && !argument.is_global_set())
        })
        .filter_map(|argument| argument.get_long().map(|long| format!("--{long}")))
        .collect()
}

/// The guide's required content, read from the `clap` definition.
fn expected_sections() -> Vec<Expected> {
    // `build` adds the generated `--help` and `--version`.
    let mut root = Cli::command();
    root.build();
    let mut sections = vec![Expected {
        heading: GLOBAL_HEADING.to_owned(),
        flags: long_flags(&root, true),
    }];
    sections.extend(
        root.get_subcommands()
            // The generated `help` subcommand is covered by `--help`.
            .filter(|command| command.get_name() != "help")
            .map(|command| Expected {
                heading: command.get_name().to_owned(),
                flags: long_flags(command, false),
            }),
    );
    sections
}

/// The text under the `## ` heading `heading` (backticks ignored), up to the
/// next `## ` heading.
fn section_body<'guide>(guide: &'guide str, heading: &str) -> Option<&'guide str> {
    let mut start = None;
    let mut offset = 0;
    for line in guide.split_inclusive('\n') {
        if let Some(title) = line.strip_prefix("## ") {
            if let Some(begin) = start {
                return Some(&guide[begin..offset]);
            }
            if title.trim().replace('`', "") == heading {
                start = Some(offset + line.len());
            }
        }
        offset += line.len();
    }
    start.map(|begin| &guide[begin..])
}

/// Every `--long-flag` token in `text`.
fn flag_tokens(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut rest = text;
    while let Some(position) = rest.find("--") {
        let before_is_dash = rest[..position].ends_with('-');
        let after = &rest[position + 2..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
            .collect();
        if !before_is_dash && name.starts_with(|c: char| c.is_ascii_lowercase()) {
            tokens.insert(format!("--{name}"));
        }
        rest = after;
    }
    tokens
}

/// Everything wrong with `guide` against `expected`, one message per problem.
fn problems(guide: &str, expected: &[Expected]) -> Vec<String> {
    let mut found = Vec::new();
    for section in expected {
        let Some(body) = section_body(guide, &section.heading) else {
            found.push(format!("no section `## {}`", section.heading));
            continue;
        };
        let documented = documented_flags(body);
        for flag in section.flags.difference(&documented) {
            found.push(format!("`{}` does not document {flag}", section.heading));
        }
        for flag in flag_tokens(body).difference(&section.flags) {
            found.push(format!(
                "`{}` documents {flag}, which the program does not have",
                section.heading
            ));
        }
    }
    found.extend(stale_sections(guide, expected));
    found
}

/// The flags documented in `body`: those in the first cell of a table row.
/// Examples and prose do not count.
fn documented_flags(body: &str) -> BTreeSet<String> {
    let first_cells: String = body
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|row| row.split('|').next())
        .collect::<Vec<_>>()
        .join("\n");
    flag_tokens(&first_cells)
}

/// Sections with a flag table whose heading is no command of the program: a
/// page left behind for a command that was removed or renamed.
fn stale_sections(guide: &str, expected: &[Expected]) -> Vec<String> {
    guide
        .lines()
        .filter_map(|line| line.strip_prefix("## "))
        .map(|title| title.trim().replace('`', ""))
        .filter(|heading| expected.iter().all(|section| section.heading != *heading))
        .filter(|heading| {
            section_body(guide, heading).is_some_and(|body| !documented_flags(body).is_empty())
        })
        .map(|heading| format!("`## {heading}` has a flag table but is no command of the program"))
        .collect()
}

fn guide_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/cli.md")
}

fn real_guide() -> String {
    fs::read_to_string(guide_path()).expect("docs/guide/cli.md must exist")
}

#[test]
fn the_definition_has_the_commands_and_flags_the_guide_is_checked_against() {
    // Guards the derivation itself: an empty list would make every check pass.
    let sections = expected_sections();
    let headings: Vec<&str> = sections.iter().map(|s| s.heading.as_str()).collect();
    assert_eq!(
        headings,
        [
            GLOBAL_HEADING,
            "send",
            "resend",
            "receive",
            "create-identity",
            "recover",
            "answer-change",
            "unlock",
            "change-password",
            "add-contact",
            "accept-invitation",
            "end-network",
            "use-network",
            "verify",
            "reconfirm",
            "delete-history",
            "history-retention",
            "devices",
            "contact-devices",
            "revoke-device",
            "publish-device-list",
            "link-device",
            "approve-link",
            "forget-key-store-attempts",
            "node-id",
            "resend-first-publication",
            "list-networks",
            "join-network"
        ]
    );
    let receive = &sections[3].flags;
    assert!(receive.contains("--expect-stdin"), "{receive:?}");
    let create = &sections[4].flags;
    assert!(create.contains("--network"), "{create:?}");
    let answer = &sections[6].flags;
    assert!(
        answer.contains("--change") && answer.contains("--answer"),
        "{answer:?}"
    );
    let recover = &sections[5].flags;
    assert!(recover.contains("--node"), "{recover:?}");
    assert!(!recover.contains("--network"), "{recover:?}");
    assert!(sections[0].flags.contains("--version"));
    assert!(sections[0].flags.contains("--allow-internal-addresses"));
    assert!(!sections[1].flags.contains("--allow-internal-addresses"));
    let link = &sections[21].flags;
    assert!(link.contains("--password-only"), "{link:?}");
    let approve = &sections[22].flags;
    assert!(approve.contains("--network"), "{approve:?}");
    assert!(!approve.contains("--password-only"), "{approve:?}");
    let retention = &sections[16].flags;
    assert!(
        retention.contains("--keep") && retention.contains("--off"),
        "{retention:?}"
    );
}

#[test]
fn the_guide_documents_every_command_and_flag_and_nothing_else() {
    let found = problems(&real_guide(), &expected_sections());
    assert!(
        found.is_empty(),
        "docs/guide/cli.md is out of date: {found:#?}"
    );
}

#[test]
fn the_guide_and_the_help_state_the_invitation_cap_of_the_sdk() {
    let sentence = format!("At most {MAX_INVITATION_TEXT_BYTES} bytes are read");
    let mut root = Cli::command();
    root.build();
    let help = root
        .find_subcommand("accept-invitation")
        .and_then(|command| command.get_long_about())
        .map(ToString::to_string)
        .expect("accept-invitation has a long help");

    assert!(flat(&real_guide()).contains(&sentence), "the guide");
    assert!(flat(&help).contains(&sentence), "the help");
}

#[test]
fn the_guide_names_no_card_id_or_studio_word() {
    let guide = real_guide();
    for word in ["PS-", "board", "reviewer", "producer"] {
        assert!(!guide.contains(word), "docs/guide/cli.md mentions {word}");
    }
}

#[test]
fn a_flag_missing_from_the_guide_is_reported() {
    // Negative control: the real page with one flag mention removed.
    let guide = real_guide().replace("`--timeout-secs <n>`", "`--timeout <n>`");
    let found = problems(&guide, &expected_sections());
    assert!(
        found.iter().any(|m| m.contains("--timeout-secs")),
        "{found:?}"
    );
}

#[test]
fn a_command_missing_from_the_guide_is_reported() {
    // Negative control: the `send` section loses its heading.
    let guide = real_guide().replace("## `send`", "## `transmit`");
    let found = problems(&guide, &expected_sections());
    assert!(
        found.iter().any(|m| m.contains("no section `## send`")),
        "{found:?}"
    );
}

#[test]
fn a_flag_the_program_does_not_have_is_reported() {
    // Negative control: the guide promises a flag that does not exist.
    let guide = real_guide().replace("`--expect-stdin` |", "`--expect-stdin` `--made-up` |");
    let found = problems(&guide, &expected_sections());
    assert!(found.iter().any(|m| m.contains("--made-up")), "{found:?}");
}

#[test]
fn a_flag_documented_under_the_wrong_command_is_reported() {
    // `--card-out` is required by `receive` and optional for `send`; moving the
    // `send` row away must not be hidden by the `receive` row.
    let guide = real_guide().replace(
        "| `--card-out <path>` | no | none |",
        "| `--card-out-x <path>` | no | none |",
    );
    let found = problems(&guide, &expected_sections());
    assert!(
        found
            .iter()
            .any(|m| m.contains("`send` does not document --card-out")),
        "{found:?}"
    );
}

#[test]
fn flag_tokens_ignore_the_argument_separator() {
    let tokens = flag_tokens("cargo run -p pigeon-cli -- send --node x");
    assert_eq!(tokens, BTreeSet::from(["--node".to_owned()]));
}

#[test]
fn a_flag_table_under_a_removed_command_is_reported() {
    // Negative control: the program has no `forward` command, yet the page
    // keeps a section with a flag table for it.
    let guide = format!(
        "{}\n## `forward`\n\n| Flag | What |\n| --- | --- |\n| `--node <multiaddr>` | x |\n",
        real_guide()
    );
    let found = problems(&guide, &expected_sections());
    assert!(
        found.iter().any(|m| m.contains("`## forward`")),
        "{found:?}"
    );
}

#[test]
fn an_empty_guide_is_refused() {
    let found = problems("", &expected_sections());
    assert!(found.iter().any(|m| m.contains("no section")), "{found:?}");
}

#[test]
fn a_guide_with_headings_but_no_flag_tables_is_refused() {
    let guide = "## Global options\n\n## `send`\n\n## `receive`\n";
    let found = problems(guide, &expected_sections());
    assert!(
        found
            .iter()
            .any(|m| m.contains("`send` does not document --node")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|m| m.contains("does not document --help")),
        "{found:?}"
    );
}

#[test]
fn flag_tokens_keep_digits_in_a_flag_name() {
    let tokens = flag_tokens("`--ipv4-prefix-bits <n>`");
    assert_eq!(tokens, BTreeSet::from(["--ipv4-prefix-bits".to_owned()]));
}

/// The guide says how to delete a leftover item by hand: the two labels, the two
/// service attributes, the one `account` value, how to read the name of a profile
/// that is kept and never to delete it, and where the command is documented.
#[test]
fn the_guide_documents_the_command_and_the_manual_delete_by_label_and_attribute() {
    let guide = real_guide();
    let profile = flat(section_body(&guide, "The profile").expect("the section `The profile`"));
    let command = flat(
        section_body(&guide, "forget-key-store-attempts")
            .expect("the section `forget-key-store-attempts`"),
    );
    for needle in [
        "### Key store set-ups that never finished",
        "the item labelled `Pigeon Swarm device key` with `service=pigeon-swarm` and that",
        "`account` value, then the item labelled `Pigeon Swarm key witness` with",
        "`service=pigeon-swarm-witness` and the same `account` value",
        "Never delete an item whose name is in the `.locator-10` file of a profile you keep",
        "`<profile>.locator-10`",
        "pigeon-swarm-t1:[0-9a-f]{144}",
        "`Pigeon Swarm store mark`",
    ] {
        assert!(profile.contains(needle), "`The profile` lacks: {needle}");
    }
    for needle in [
        "`--profile <path>`",
        "exactly `yes`",
        "a pipe or a file is refused",
        "`key store set-ups: <n> forgotten, <n> gone from the key store, <n> kept`",
        "no line says that an item was deleted",
    ] {
        assert!(
            command.contains(needle),
            "`forget-key-store-attempts` lacks: {needle}"
        );
    }
}

/// The guide says how a card differs from a username, why the safety number is compared in both
/// cases, and the text of each way a lookup fails, as the program prints it.
#[test]
fn the_guide_tells_a_username_from_a_card_and_lists_how_a_lookup_fails() {
    let guide = real_guide();
    let section = flat(section_body(&guide, "add-contact").expect("the section `add-contact`"));
    let not_found = CommandError::UsernameNotFound.to_string();
    let held_twice = CommandError::UsernameHeldTwice.to_string();
    let refusal = TransportError::DirectoryRefused {
        code: 1.try_into().unwrap(),
        current: None,
    };
    let refused = CommandError::LookupRefused(refusal).to_string();
    let not_reached = CommandError::LookupNotAnswered(TransportError::TimedOut).to_string();
    let needles = [
        "A card is what the person hands you; a full username is looked up at a node",
        "So compare the safety number in both cases",
        &not_found,
        &held_twice,
        &refused,
        &not_reached,
        "the exit code is 2, no profile is opened and no node is asked",
        NODES_REMOVED,
        NODES_REPLACED,
        NODES_STORED,
    ];

    assert_eq!(lacking(&section, &needles), Vec::<&str>::new());
}

/// The text with every run of white space made one space, so a line break of the page is no part
/// of a phrase.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The phrases of `needles` that `text` lacks, in order.
fn lacking<'needle>(text: &str, needles: &[&'needle str]) -> Vec<&'needle str> {
    needles
        .iter()
        .copied()
        .filter(|needle| !text.contains(needle))
        .collect()
}

/// What `docs/guide/node.md` says about the command: its name and argument, what it prints, why
/// `--peer` still needs the ID, the privileges of a listed peer, the comparison, and that nothing
/// is saved.
const NODE_GUIDE_PHRASES: [&str; 12] = [
    "`pigeon-cli node-id <name>:<port>`",
    "`address <multiaddr>`",
    "`short-id <characters>`",
    "`--peer` keeps requiring the ID",
    "A name proves nothing",
    "it skips the request rate",
    "gets reserved connection slots",
    "is treated as a replica of mailboxes",
    "Compare the short ID with the owner of the other node over a channel you trust",
    "never writes the ID into a file and never adds a peer",
    "refuses a name that resolves to an address no node can be at",
    "The node also dials IP addresses only",
];

fn node_guide() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/node.md");
    flat(&fs::read_to_string(path).expect("docs/guide/node.md must exist"))
}

#[test]
fn the_node_guide_documents_node_id_and_why_peer_needs_the_id() {
    assert_eq!(
        lacking(&node_guide(), &NODE_GUIDE_PHRASES),
        Vec::<&str>::new()
    );
}

#[test]
fn a_node_guide_that_drops_a_phrase_is_reported() {
    // Negative control: the real page without the privileges of a listed peer.
    let guide = node_guide().replace("it skips the request rate", "it is listed");
    assert_eq!(
        lacking(&guide, &NODE_GUIDE_PHRASES),
        ["it skips the request rate"]
    );
}

/// The cli guide has the section of the command, with its argument and what it prints.
#[test]
fn the_cli_guide_documents_node_id() {
    let guide = real_guide();
    let section = flat(section_body(&guide, "node-id").expect("the section `node-id`"));
    assert_eq!(
        lacking(
            &section,
            &[
                "pigeon-cli node-id node.example.org:2049",
                "it opens no profile and reads no password",
                "`address <multiaddr>`",
                "`short-id <characters>`",
                "never the name: a node dials IP addresses only",
                "Compare the short ID",
                "never writes the ID into a file and never adds a peer",
                "exits 1 with the cause",
            ]
        ),
        Vec::<&str>::new()
    );
}
