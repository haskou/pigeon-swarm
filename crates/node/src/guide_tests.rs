// SPDX-License-Identifier: AGPL-3.0-only
//! The user guide page `docs/guide/node.md` stays in step with the node's
//! command line.
//!
//! The expected content is derived from the `clap` definition
//! ([`Config`]): every long flag, its environment variable and its default.
//! The page must have one row in its settings table for each of them; a row the
//! program does not back, a wrong variable, a wrong default, or a mention of a
//! flag or variable the program lacks fails the test.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

use clap::{ArgAction, CommandFactory as _};

use crate::config::Config;

/// Heading (without `## `) of the section that holds the settings table.
const SETTINGS_HEADING: &str = "Settings";

/// Flags that the guide may name in prose although they belong to another
/// program (`pigeon-cli`, which the node's clients use).
const FOREIGN_FLAGS: [&str; 1] = ["--node"];

/// Defaults that are several values and that the page describes in words: the
/// flag and what its cell must start with. The test that derives the
/// expectations refuses a multi-valued default that is not listed here, and
/// pins the values, so a change of either side fails until both are updated.
const PROSE_DEFAULTS: [(&str, &str); 0] = [];

/// Flags with no `clap` default because the value is computed from the machine
/// when the flag is not given: the flag and what its cell must start with
/// instead of `none`. A default computed from the host cannot be a `clap`
/// default, which the surface snapshot would pin as one machine's value. The
/// test that pins the list refuses a flag that has a `clap` default.
const COMPUTED_DEFAULTS: [(&str, &str); 2] = [
    ("--max-concurrent-record-verifications", "half of the cores"),
    (
        "--max-concurrent-publishes-per-prefix",
        "2, or the verification limit",
    ),
];

/// The values `--listen` has when it is not given (pinned, see
/// [`PROSE_DEFAULTS`]).
const LISTEN_DEFAULTS: [&str; 1] = ["/ip4/0.0.0.0/tcp/0"];

/// What the guide must say about one setting.
#[derive(Debug, PartialEq, Eq)]
struct Setting {
    /// The environment variable, if the flag has one.
    env: Option<String>,
    /// What the default cell must start with.
    default: String,
}

/// The settings the guide must document, by long flag with its `--` prefix.
fn expected_settings() -> BTreeMap<String, Setting> {
    // `build` adds the generated `--help` and `--version` and propagates the
    // global flags into the subcommands.
    let mut root = Config::command();
    root.build();
    root.get_arguments()
        .filter(|argument| !matches!(argument.get_id().as_str(), "help" | "version"))
        .filter_map(|argument| {
            let flag = format!("--{}", argument.get_long()?);
            let defaults: Vec<String> = argument
                .get_default_values()
                .iter()
                .map(|value| value.to_string_lossy().into_owned())
                .collect();
            let default = if matches!(argument.get_action(), ArgAction::SetTrue) {
                "off".to_owned()
            } else if defaults.is_empty() {
                computed_default(&flag)
            } else if let [only] = defaults.as_slice() {
                only.clone()
            } else {
                prose_default(&flag)
            };
            let env = argument
                .get_env()
                .map(|variable| variable.to_string_lossy().into_owned());
            Some((flag, Setting { env, default }))
        })
        .collect()
}

/// What the cell of a flag with no `clap` default must start with: its
/// computed-default wording, or `none`.
fn computed_default(flag: &str) -> String {
    COMPUTED_DEFAULTS
        .iter()
        .find(|(listed, _)| *listed == flag)
        .map_or_else(|| "none".to_owned(), |(_, wording)| (*wording).to_owned())
}

/// What the cell of a multi-valued default must start with.
fn prose_default(flag: &str) -> String {
    PROSE_DEFAULTS
        .iter()
        .find(|(listed, _)| *listed == flag)
        .map_or_else(
            || format!("<no wording listed in PROSE_DEFAULTS for {flag}>"),
            |(_, wording)| (*wording).to_owned(),
        )
}

/// The text under the `## ` heading `heading`, up to the next `## ` heading.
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

/// Every `--long-flag` token in `text`. A name may hold digits
/// (`--ipv4-prefix-bits`); the `--` argument separator is no flag.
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

/// Every `PIGEON_...` environment variable name in `text`. The placeholder
/// `PIGEON_...` (a prefix with nothing after the underscore) is no name.
fn env_tokens(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut rest = text;
    while let Some(position) = rest.find("PIGEON_") {
        let after = &rest[position..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
            .collect();
        let starts_a_word = !rest[..position].ends_with(|c: char| c.is_ascii_alphanumeric());
        if starts_a_word && !name.ends_with('_') {
            tokens.insert(name.clone());
        }
        rest = &after[name.len()..];
    }
    tokens
}

/// One row of the settings table: its cells, without backticks or padding.
struct Row {
    flags: BTreeSet<String>,
    env: String,
    default: String,
}

/// The rows of the table in `body`: lines whose first cell opens with a
/// backtick. The header and the separator do not count. A row with fewer than
/// four cells is reported by the caller.
fn table_rows(body: &str) -> Vec<Result<Row, String>> {
    body.lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.trim().trim_matches('|').split('|').collect();
            let [flag, env, default, _meaning] = cells.as_slice() else {
                return Err(format!(
                    "the row `{line}` does not have the four cells flag, variable, default, meaning"
                ));
            };
            Ok(Row {
                flags: flag_tokens(flag),
                env: env.replace('`', "").trim().to_owned(),
                default: default.replace('`', "").trim().to_owned(),
            })
        })
        .collect()
}

/// Every flag the guide names: on any line outside
/// code fences, in code or in plain prose, and on fenced lines that run
/// `pigeon-node`. Other fenced lines (the `docker` options) belong to other
/// programs.
fn flag_mentions(guide: &str) -> BTreeSet<String> {
    let mut mentions = BTreeSet::new();
    let mut in_fence = false;
    for line in guide.lines() {
        if line.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence || line.contains("pigeon-node") {
            mentions.extend(flag_tokens(line));
        }
    }
    mentions
}

/// Everything wrong with `guide` against `expected`, one message per problem.
fn problems(guide: &str, expected: &BTreeMap<String, Setting>) -> Vec<String> {
    let mut found = BTreeSet::new();
    let Some(body) = section_body(guide, SETTINGS_HEADING) else {
        return vec![format!("no section `## {SETTINGS_HEADING}`")];
    };
    let rows = table_rows(body);
    let mut documented = BTreeSet::new();
    for row in rows {
        match row {
            Err(message) => {
                found.insert(message);
            }
            Ok(row) => check_row(&row, expected, &mut documented, &mut found),
        }
    }
    for flag in expected.keys().filter(|flag| !documented.contains(*flag)) {
        found.insert(format!("the settings table does not document {flag}"));
    }
    check_names(guide, expected, &mut found);
    found.into_iter().collect()
}

/// Checks one table row against the setting it documents.
fn check_row(
    row: &Row,
    expected: &BTreeMap<String, Setting>,
    documented: &mut BTreeSet<String>,
    found: &mut BTreeSet<String>,
) {
    let [flag] = row.flags.iter().collect::<Vec<_>>()[..] else {
        found.insert(format!(
            "a settings row must name exactly one flag, this one names {:?}",
            row.flags
        ));
        return;
    };
    if !documented.insert(flag.clone()) {
        found.insert(format!("the settings table documents {flag} twice"));
    }
    let Some(setting) = expected.get(flag) else {
        return; // reported by `check_names`
    };
    let wanted_env = setting.env.as_deref().unwrap_or("none");
    if row.env != wanted_env {
        found.insert(format!(
            "{flag} has variable `{}` in the guide, the program uses `{wanted_env}`",
            row.env
        ));
    }
    let default_is_right = row.default == setting.default
        || row
            .default
            .strip_prefix(setting.default.as_str())
            .is_some_and(|rest| rest.starts_with(' '));
    if !default_is_right {
        found.insert(format!(
            "{flag} has default `{}` in the guide, the program uses `{}`",
            row.default, setting.default
        ));
    }
}

/// Flags and variables that the guide names anywhere and the program lacks.
fn check_names(guide: &str, expected: &BTreeMap<String, Setting>, found: &mut BTreeSet<String>) {
    for flag in flag_mentions(guide) {
        let known = expected.contains_key(&flag)
            || matches!(flag.as_str(), "--help" | "--version")
            || FOREIGN_FLAGS.contains(&flag.as_str());
        if !known {
            found.insert(format!("the guide names {flag}, which the program lacks"));
        }
    }
    let variables: BTreeSet<&str> = expected
        .values()
        .filter_map(|setting| setting.env.as_deref())
        .collect();
    for variable in env_tokens(guide) {
        if !variables.contains(variable.as_str()) {
            found.insert(format!(
                "the guide names {variable}, which the program lacks"
            ));
        }
    }
}

fn real_guide() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/node.md");
    fs::read_to_string(path).expect("docs/guide/node.md must exist")
}

/// The real guide with `from` replaced by `to`; refuses an edit that changes
/// nothing, so a negative control cannot pass because its edit missed.
fn edited(from: &str, to: &str) -> String {
    let guide = real_guide();
    assert!(guide.contains(from), "the guide has no `{from}` to edit");
    guide.replace(from, to)
}

fn has_message(found: &[String], part: &str) -> bool {
    found.iter().any(|message| message.contains(part))
}

#[test]
fn the_definition_has_the_flags_the_guide_is_checked_against() {
    // Guards the derivation itself: an empty map would make every check pass.
    let settings = expected_settings();
    assert!(settings.len() >= 20, "{:?}", settings.keys());
    assert_eq!(settings["--listen"].env.as_deref(), Some("PIGEON_LISTEN"));
    assert_eq!(settings["--peer"].env.as_deref(), Some("PIGEON_PEERS"));
    assert_eq!(settings["--data-dir"].default, "data");
    assert_eq!(settings["--allow-new-mailboxes"].default, "off");
    assert_eq!(settings["--put-replay-window-secs"].default, "300");
    assert_eq!(settings["--max-mailboxes"].default, "none");
    assert_eq!(settings["--max-total-bytes"].default, "1073741824");
    assert_eq!(settings["--requests-per-second"].default, "10");
    assert!(!settings.contains_key("--help"));
    assert!(!settings.contains_key("--version"));
}

#[test]
fn every_argument_but_help_and_version_has_a_long_flag() {
    // `expected_settings` skips arguments without a long flag; none may hide.
    let mut root = Config::command();
    root.build();
    let without_long_flag: Vec<String> = root
        .get_arguments()
        .filter(|argument| !matches!(argument.get_id().as_str(), "help" | "version"))
        .filter(|argument| argument.get_long().is_none())
        .map(|argument| argument.get_id().to_string())
        .collect();
    assert!(
        without_long_flag.is_empty(),
        "arguments the guide check cannot see: {without_long_flag:?}"
    );
}

#[test]
fn every_flag_has_an_environment_variable_in_the_definition() {
    let missing: Vec<String> = expected_settings()
        .into_iter()
        .filter(|(_, setting)| setting.env.is_none())
        .map(|(flag, _)| flag)
        .collect();
    assert!(missing.is_empty(), "flags without a variable: {missing:?}");
}

#[test]
fn a_multi_valued_default_has_its_wording_and_values_pinned() {
    let mut root = Config::command();
    root.build();
    let multi_valued: Vec<String> = root
        .get_arguments()
        .filter(|argument| argument.get_default_values().len() > 1)
        .filter_map(|argument| argument.get_long().map(|long| format!("--{long}")))
        .collect();
    let listed: Vec<String> = PROSE_DEFAULTS
        .iter()
        .map(|(flag, _)| (*flag).to_owned())
        .collect();
    assert_eq!(multi_valued, listed);
    let address_argument = root
        .get_arguments()
        .find(|argument| argument.get_long() == Some("listen"))
        .expect("--listen exists");
    let defaults: Vec<String> = address_argument
        .get_default_values()
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();
    assert_eq!(defaults, LISTEN_DEFAULTS);
}

#[test]
fn a_computed_default_is_a_flag_without_a_clap_default() {
    let mut root = Config::command();
    root.build();
    for (flag, _) in COMPUTED_DEFAULTS {
        let argument = root
            .get_arguments()
            .find(|argument| {
                argument
                    .get_long()
                    .map(|long| format!("--{long}"))
                    .as_deref()
                    == Some(flag)
            })
            .unwrap_or_else(|| panic!("{flag} exists"));
        assert!(
            argument.get_default_values().is_empty(),
            "{flag} has a default of its own, so it needs no entry in COMPUTED_DEFAULTS"
        );
    }
}

#[test]
fn the_guide_documents_every_flag_variable_and_default_and_nothing_else() {
    let found = problems(&real_guide(), &expected_settings());
    assert!(
        found.is_empty(),
        "docs/guide/node.md is out of date: {found:#?}"
    );
}

#[test]
fn the_guide_names_no_card_id_or_studio_word() {
    let guide = real_guide();
    for word in ["PS-", "board", "reviewer", "producer"] {
        assert!(!guide.contains(word), "docs/guide/node.md mentions {word}");
    }
}

#[test]
fn a_flag_missing_from_the_guide_is_reported() {
    // Negative control: the `--allow-new-mailboxes` row names another flag.
    let guide = edited(
        "| `--allow-new-mailboxes` |",
        "| `--allow-new-mailboxes-x` |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "does not document --allow-new-mailboxes"),
        "{found:?}"
    );
}

#[test]
fn a_flag_the_program_does_not_have_is_reported() {
    // Negative control: a row for a flag that does not exist.
    let guide = edited(
        "| `--allow-new-mailboxes` |",
        "| `--made-up` | `PIGEON_ALLOW_NEW_MAILBOXES` | off | x |\n| `--allow-new-mailboxes` |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names --made-up, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_flag_the_program_does_not_have_is_reported_in_prose() {
    let guide = edited(
        "Choose one\n  with `--listen`",
        "Choose one\n  with `--bind`",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names --bind, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_wrong_environment_variable_is_reported() {
    // Negative control: the variable of `--redial-secs` is misspelled.
    let guide = edited("`PIGEON_REDIAL_SECS`", "`PIGEON_REDIAL_SECOND`");
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "--redial-secs has variable `PIGEON_REDIAL_SECOND`"),
        "{found:?}"
    );
    assert!(
        has_message(
            &found,
            "names PIGEON_REDIAL_SECOND, which the program lacks"
        ),
        "{found:?}"
    );
}

#[test]
fn an_environment_variable_the_program_does_not_have_is_reported_in_a_command() {
    // Negative control: the container example sets a variable no flag reads.
    let guide = edited("-e PIGEON_MAX_MAILBOXES=16", "-e PIGEON_MAX_BOXES=16");
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names PIGEON_MAX_BOXES, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_wrong_default_is_reported() {
    // Negative control: the default of `--max-incoming-connections` is 512.
    let guide = edited(
        "`PIGEON_MAX_INCOMING_CONNECTIONS` | 512 |",
        "`PIGEON_MAX_INCOMING_CONNECTIONS` | 513 |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "--max-incoming-connections has default `513`"),
        "{found:?}"
    );
}

#[test]
fn a_default_that_only_starts_like_the_right_one_is_reported() {
    // `5` is the default of `--redial-secs`; `50` is not `5` followed by a word.
    let guide = edited("`PIGEON_REDIAL_SECS` | 5 |", "`PIGEON_REDIAL_SECS` | 50 |");
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "--redial-secs has default `50`"),
        "{found:?}"
    );
}

fn problems_of_total_bytes_row(default: &str) -> BTreeSet<String> {
    let row = Row {
        flags: BTreeSet::from(["--max-total-bytes".to_owned()]),
        env: "PIGEON_MAX_TOTAL_BYTES".to_owned(),
        default: default.to_owned(),
    };
    let mut found = BTreeSet::new();
    check_row(&row, &expected_settings(), &mut BTreeSet::new(), &mut found);
    found
}

#[test]
fn a_default_with_a_note_after_the_value_is_accepted() {
    assert!(problems_of_total_bytes_row("1073741824 (1 GiB)").is_empty());
}

#[test]
fn a_default_that_continues_the_value_without_a_space_is_reported() {
    assert!(!problems_of_total_bytes_row("1073741824x").is_empty());
}

#[test]
fn a_flag_renamed_inside_a_command_example_is_reported() {
    // Negative control: the `Starting it` example uses `--max-mailbox`.
    let guide = edited(
        "--allow-new-mailboxes --max-mailboxes 16\n```",
        "--allow-new-mailboxes --max-mailbox 16\n```",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names --max-mailbox, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_flag_in_plain_prose_is_reported() {
    // Negative control: a flag outside any code span.
    let guide = edited("Choose one\n  with `--listen`", "Choose one\n  with --bind");
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names --bind, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_flag_in_a_code_span_that_does_not_start_with_it_is_reported() {
    // Negative control: `pigeon-node health --bind` is a span of its own.
    let guide = edited(
        "`pigeon-node health` does not start",
        "`pigeon-node health --bind` does not start",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "names --bind, which the program lacks"),
        "{found:?}"
    );
}

#[test]
fn a_wrong_off_default_is_reported() {
    // Negative control: a switch is off unless given.
    let guide = edited(
        "`PIGEON_ALLOW_NEW_MAILBOXES` | off |",
        "`PIGEON_ALLOW_NEW_MAILBOXES` | on |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "--allow-new-mailboxes has default `on`"),
        "{found:?}"
    );
}

#[test]
fn a_wrong_no_default_is_reported() {
    // Negative control: `--max-mailboxes` has no default.
    let guide = edited(
        "`PIGEON_MAX_MAILBOXES` | none |",
        "`PIGEON_MAX_MAILBOXES` | 100 |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "--max-mailboxes has default `100`"),
        "{found:?}"
    );
}

#[test]
fn a_changed_listen_wording_is_reported() {
    let guide = edited(
        "`/ip4/0.0.0.0/tcp/0` (TCP on any interface, port 0)",
        "`/ip4/0.0.0.0/tcp/4001` (TCP on any interface, port 4001)",
    );
    let found = problems(&guide, &expected_settings());
    assert!(has_message(&found, "--listen has default"), "{found:?}");
}

#[test]
fn a_flag_documented_twice_is_reported() {
    let guide = edited(
        "| `--allow-new-mailboxes` |",
        "| `--allow-new-mailboxes` | `PIGEON_ALLOW_NEW_MAILBOXES` | off | x |\n| `--allow-new-mailboxes` |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "documents --allow-new-mailboxes twice"),
        "{found:?}"
    );
}

#[test]
fn a_row_with_a_missing_cell_is_reported() {
    let guide = edited(
        "| `--allow-new-mailboxes` | `PIGEON_ALLOW_NEW_MAILBOXES` | off |",
        "| `--allow-new-mailboxes` | off |",
    );
    let found = problems(&guide, &expected_settings());
    assert!(
        has_message(&found, "does not have the four cells"),
        "{found:?}"
    );
}

#[test]
fn an_empty_guide_is_refused() {
    let found = problems("", &expected_settings());
    assert_eq!(found, ["no section `## Settings`"]);
}

#[test]
fn a_guide_with_the_heading_but_no_table_is_refused() {
    let found = problems("## Settings\n\nNothing here.\n", &expected_settings());
    assert!(
        has_message(&found, "does not document --listen"),
        "{found:?}"
    );
    assert!(
        has_message(&found, "does not document --ipv6-prefix-bits"),
        "{found:?}"
    );
}

#[test]
fn flag_tokens_ignore_the_argument_separator() {
    let tokens = flag_tokens("cargo run -p pigeon-node -- --data-dir x");
    assert_eq!(tokens, BTreeSet::from(["--data-dir".to_owned()]));
}

#[test]
fn flag_tokens_keep_digits_in_a_flag_name() {
    let tokens = flag_tokens("`--ipv4-prefix-bits <n>`");
    assert_eq!(tokens, BTreeSet::from(["--ipv4-prefix-bits".to_owned()]));
}

#[test]
fn env_tokens_keep_digits_and_skip_the_placeholder() {
    let tokens = env_tokens("`PIGEON_IPV4_PREFIX_BITS` and `PIGEON_...=...` and XPIGEON_A");
    assert_eq!(
        tokens,
        BTreeSet::from(["PIGEON_IPV4_PREFIX_BITS".to_owned()])
    );
}

/// The QUIC residual of spec section 4.5 ("Residual, QUIC listener turned on
/// by its owner"), one string. It is the text the user signs,
/// so the four documents that hold it must read the same word for word; a change
/// here is a change of the signed text. The "user sign-off pending" marker and
/// the date of the signature stand outside it, in the surrounding text.
const SIGNED_QUIC_RESIDUAL: &str = "QUIC listens only on an address its owner passes to --listen; with a QUIC listener on, every Initial costs the node one ECDHE and one signature before any limit, from any spoofed source, and the node caps neither their rate nor that cost: 10 000 spoofed Initials a second (about 12 MB/s) cut a running transfer from 947 to between 267 and 815 Mbit/s and timed out 13 of 36 member connects (ADR 0009 section 1.2, a Docker VM with 4 vCPUs); each Initial also takes one of the 128 shared handshake slots for up to 5 s, so about 26 spoofed Initials a second (about 31 KB/s) from 8 or more spoofed IPv4 addresses refuse every new incoming connection on TCP and QUIC while they last and up to 5 s after; to each spoofed source the node sends at most three times the bytes it received; open connections keep working, slower under the flood, and a client idle 60 s is refused at its next connect; limit numbers are the defaults, the 26 a second and the 5 s are computed and pinned by tests, the 10 000 a second numbers are measured";

/// The documents that hold [`SIGNED_QUIC_RESIDUAL`] verbatim, by path from the
/// repository root.
const SIGNED_QUIC_RESIDUAL_HOMES: [&str; 4] = [
    "docs/architecture/v1-design.md",
    "docs/security/threat-model.md",
    "docs/security/M1-review.md",
    "docs/guide/node.md",
];

/// `text` with every run of white space (a hard wrap too) as one space.
fn collapse_white_space(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// How many times `signed` stands in `home`, wrapping aside.
fn occurrences_of(signed: &str, home: &str) -> usize {
    collapse_white_space(home)
        .matches(&collapse_white_space(signed))
        .count()
}

#[test]
fn the_signed_quic_residual_reads_the_same_in_every_home() {
    for home in SIGNED_QUIC_RESIDUAL_HOMES {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(home);
        let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{home}: {err}"));
        assert_eq!(
            occurrences_of(SIGNED_QUIC_RESIDUAL, &text),
            1,
            "{home} must hold the signed QUIC residual exactly once"
        );
    }
}

#[test]
fn a_changed_or_repeated_signed_text_is_reported() {
    let signed = SIGNED_QUIC_RESIDUAL;
    assert_eq!(occurrences_of(signed, &format!("a {signed} b")), 1);
    assert_eq!(occurrences_of(signed, &format!("{signed}\n{signed}")), 2);
    let wrapped = signed.replacen(' ', "\n", 5);
    assert_eq!(
        occurrences_of(signed, &wrapped),
        1,
        "a hard wrap is not a change"
    );
    let changed = signed.replacen("three times", "four times", 1);
    assert_ne!(
        changed, signed,
        "the negative control must change something"
    );
    assert_eq!(occurrences_of(signed, &changed), 0);
    assert_eq!(occurrences_of(signed, ""), 0);
}
