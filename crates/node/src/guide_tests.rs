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
    num::NonZeroU64,
    path::PathBuf,
};

use clap::{ArgAction, CommandFactory as _, Parser as _};

use crate::{
    config::Config,
    registry::prefix_share::{PrefixDivisor, share_of},
    store::{MIN_MAILBOX_BYTES, mailbox_byte_cap},
};

/// Heading (without `## `) of the section that holds the settings table.
const SETTINGS_HEADING: &str = "Settings";

/// Flags that the guide may name in prose although they belong to another
/// program (`pigeon-cli`, which the node's clients use, and `docker`, whose
/// `--mount` the container example gives to the operator key file).
const FOREIGN_FLAGS: [&str; 2] = ["--node", "--mount"];

/// Defaults that are several values and that the page describes in words: the
/// flag and what its cell must start with. The test that derives the
/// expectations refuses a multi-valued default that is not listed here, and
/// pins the values, so a change of either side fails until both are updated.
const PROSE_DEFAULTS: [(&str, &str); 1] = [(
    "--reserved-handle-name",
    "the 7 names pigeon, admin, administrator, support, system, security and root",
)];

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

/// The long flags of the subcommands of the node (`--ttl` of `admission-token
/// issue`): the guide describes them in prose, not in the settings table.
fn subcommand_flags() -> BTreeSet<String> {
    let mut root = Config::command();
    root.build();
    let mut flags = BTreeSet::new();
    let mut pending: Vec<&clap::Command> = root.get_subcommands().collect();
    while let Some(command) = pending.pop() {
        pending.extend(command.get_subcommands());
        flags.extend(
            command
                .get_arguments()
                .filter_map(|argument| argument.get_long())
                .map(|long| format!("--{long}")),
        );
    }
    flags
}

/// Flags and variables that the guide names anywhere and the program lacks.
fn check_names(guide: &str, expected: &BTreeMap<String, Setting>, found: &mut BTreeSet<String>) {
    let subcommand_flags = subcommand_flags();
    for flag in flag_mentions(guide) {
        let known = expected.contains_key(&flag)
            || matches!(flag.as_str(), "--help" | "--version")
            || FOREIGN_FLAGS.contains(&flag.as_str())
            || subcommand_flags.contains(&flag);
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
    assert_eq!(settings["--mailbox-admission"].default, "closed");
    assert_eq!(settings["--mailbox-prefix-divisor"].default, "64");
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

/// Edits of the real guide that the check must report, each with the message
/// it must give: the case, the text to replace, its replacement, and the parts
/// of the messages that must appear.
const REPORTED_EDITS: &[(&str, &str, &str, &[&str])] = &[
    (
        "the `--mailbox-admission` row names another flag",
        "| `--mailbox-admission <mode>` |",
        "| `--mailbox-admission-x <mode>` |",
        &["does not document --mailbox-admission"],
    ),
    (
        "a row for a flag that does not exist",
        "| `--mailbox-admission <mode>` |",
        "| `--made-up` | `PIGEON_MADE_UP` | off | x |\n| `--mailbox-admission <mode>` |",
        &["names --made-up, which the program lacks"],
    ),
    (
        "a flag that does not exist in a code span of prose",
        "Choose one\n  with `--listen`",
        "Choose one\n  with `--bind`",
        &["names --bind, which the program lacks"],
    ),
    (
        "a flag that does not exist outside any code span",
        "Choose one\n  with `--listen`",
        "Choose one\n  with --bind",
        &["names --bind, which the program lacks"],
    ),
    (
        "the variable of `--redial-secs` is misspelled",
        "`PIGEON_REDIAL_SECS`",
        "`PIGEON_REDIAL_SECOND`",
        &[
            "--redial-secs has variable `PIGEON_REDIAL_SECOND`",
            "names PIGEON_REDIAL_SECOND, which the program lacks",
        ],
    ),
    (
        "the container example sets a variable no flag reads",
        "-e PIGEON_MAX_MAILBOXES=16",
        "-e PIGEON_MAX_BOXES=16",
        &["names PIGEON_MAX_BOXES, which the program lacks"],
    ),
    (
        "the default of `--max-incoming-connections` is 118",
        "`PIGEON_MAX_INCOMING_CONNECTIONS` | 118 |",
        "`PIGEON_MAX_INCOMING_CONNECTIONS` | 513 |",
        &["--max-incoming-connections has default `513`"],
    ),
    (
        "`5` is the default of `--redial-secs`; `50` is not `5` followed by a word",
        "`PIGEON_REDIAL_SECS` | 5 |",
        "`PIGEON_REDIAL_SECS` | 50 |",
        &["--redial-secs has default `50`"],
    ),
    (
        "the `Starting it` example uses `--max-mailbox`",
        "--mailbox-admission open --max-mailboxes 16\n```",
        "--mailbox-admission open --max-mailbox 16\n```",
        &["names --max-mailbox, which the program lacks"],
    ),
    (
        "`pigeon-node health --bind` is a code span of its own",
        "`pigeon-node health` does not start",
        "`pigeon-node health --bind` does not start",
        &["names --bind, which the program lacks"],
    ),
    (
        "the mailbox admission is closed unless given",
        "`PIGEON_MAILBOX_ADMISSION` | closed |",
        "`PIGEON_MAILBOX_ADMISSION` | open |",
        &["--mailbox-admission has default `open`"],
    ),
    (
        "`--max-mailboxes` has no default",
        "`PIGEON_MAX_MAILBOXES` | none |",
        "`PIGEON_MAX_MAILBOXES` | 100 |",
        &["--max-mailboxes has default `100`"],
    ),
    (
        "the listen default is worded another way",
        "`/ip4/0.0.0.0/tcp/0` (TCP on any interface, port 0)",
        "`/ip4/0.0.0.0/tcp/4001` (TCP on any interface, port 4001)",
        &["--listen has default"],
    ),
    (
        "a flag documented twice",
        "| `--mailbox-admission <mode>` |",
        "| `--mailbox-admission <mode>` | `PIGEON_MAILBOX_ADMISSION` | closed | x |\n| `--mailbox-admission <mode>` |",
        &["documents --mailbox-admission twice"],
    ),
    (
        "a row with a missing cell",
        "| `--mailbox-admission <mode>` | `PIGEON_MAILBOX_ADMISSION` | closed |",
        "| `--mailbox-admission <mode>` | closed |",
        &["does not have the four cells"],
    ),
];

#[test]
fn an_edit_of_the_guide_that_breaks_a_row_or_a_mention_is_reported() {
    for (case, from, to, messages) in REPORTED_EDITS {
        let found = problems(&edited(from, to), &expected_settings());
        for message in *messages {
            assert!(has_message(&found, message), "{case}: {found:?}");
        }
    }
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

/// Heading (without `### `) of the section that states the share of a mailbox.
const SHARE_HEADING: &str = "The share of one mailbox";

/// `--max-mailboxes` of the worked example of that section, which also uses the
/// default of `--max-total-bytes`.
const SHARE_EXAMPLE_MAILBOXES: u64 = 100;

/// The text under the `### ` heading `heading`, up to the next heading of any
/// level, with its white space collapsed so a hard wrap is no change.
fn subsection_text(guide: &str, heading: &str) -> Option<String> {
    let mut lines = guide.lines();
    lines.find(|line| {
        line.strip_prefix("### ")
            .is_some_and(|title| title.trim() == heading)
    })?;
    let body: Vec<&str> = lines.take_while(|line| !line.starts_with('#')).collect();
    Some(collapse_white_space(&body.join("\n")))
}

/// What the section must say about the share of a mailbox, each item derived
/// from the code, and what it lacks.
fn share_problems(guide: &str) -> Vec<String> {
    let Some(text) = subsection_text(guide, SHARE_HEADING) else {
        return vec![format!("no section `### {SHARE_HEADING}`")];
    };
    let default_total = Config::try_parse_from(["pigeon-node"])
        .unwrap()
        .max_total_bytes;
    let example = mailbox_byte_cap(
        default_total,
        0,
        NonZeroU64::new(SHARE_EXAMPLE_MAILBOXES),
        MIN_MAILBOX_BYTES,
    )
    .unwrap();
    // The two fixes the start refusal prints, which the guide must name too.
    let refusal = mailbox_byte_cap(MIN_MAILBOX_BYTES, 0, NonZeroU64::new(2), MIN_MAILBOX_BYTES)
        .unwrap_err()
        .to_string();
    let mut expected = vec![
        format!(
            "`--max-mailboxes {SHARE_EXAMPLE_MAILBOXES}`, each mailbox may hold {example} bytes"
        ),
        format!("under 1 MiB ({MIN_MAILBOX_BYTES} bytes) per mailbox"),
        format!(
            "holds at most {} mailboxes",
            default_total / MIN_MAILBOX_BYTES
        ),
        "the larger of the number of mailboxes the node holds when it starts and `--max-mailboxes`"
            .to_owned(),
        // A mailbox over its new share keeps its blobs and its excess is checked
        // at the start (`mailbox_byte_cap_over`).
        "adds up what every mailbox holds above its share".to_owned(),
        "refuses to start when that sum is more than the remainder of the total".to_owned(),
        "`--intro-budget-bytes`".to_owned(),
        "17/16 of `--max-total-bytes` at the defaults".to_owned(),
    ];
    for fix in ["raise --max-total-bytes", "lower --max-mailboxes"] {
        assert!(
            refusal.contains(fix),
            "the refusal no longer says `{fix}`: {refusal}"
        );
        let (verb, flag) = fix.split_once(' ').unwrap();
        expected.push(format!("{verb} `{flag}` to"));
    }
    expected
        .into_iter()
        .filter(|part| !text.contains(part.as_str()))
        .map(|part| format!("the section lacks `{part}`"))
        .collect()
}

#[test]
fn the_guide_states_the_share_of_a_mailbox_with_the_numbers_of_the_code() {
    let found = share_problems(&real_guide());
    assert!(found.is_empty(), "docs/guide/node.md: {found:#?}");
}

#[test]
fn a_wrong_example_share_in_the_guide_is_reported() {
    let guide = edited(
        "each mailbox may hold 10737418 bytes",
        "each mailbox may hold 10737419 bytes",
    );
    let found = share_problems(&guide);
    assert!(
        has_message(&found, "each mailbox may hold 10737418 bytes"),
        "{found:?}"
    );
}

#[test]
fn a_guide_without_the_floor_or_a_named_fix_is_reported() {
    let guide = edited("under 1 MiB (1048576 bytes)", "under some floor");
    assert!(has_message(
        &share_problems(&guide),
        "under 1 MiB (1048576 bytes)"
    ));
    let guide = edited("or lower `--max-mailboxes` to", "or hold fewer to");
    assert!(has_message(
        &share_problems(&guide),
        "lower `--max-mailboxes` to"
    ));
    assert_eq!(
        share_problems(""),
        ["no section `### The share of one mailbox`"]
    );
}

/// The QUIC residual of the threat model, section 2.9 ("Residual, QUIC
/// listener turned on by its owner"), one string. It is the signed text, so
/// the two documents that hold it must read the same word for word; a change
/// here is a change of the signed text. The signature marker and its date stand
/// outside it, in the surrounding text.
const SIGNED_QUIC_RESIDUAL: &str = "QUIC listens only on an address its owner passes to --listen; with a QUIC listener on, the node answers each Initial of a source that has not shown that it receives at its address with one Retry packet and does nothing more, so a spoofed Initial costs the node one short answer, no key exchange, no signature and no handshake slot: at 10 000 a second 0.4 processor cores, a running transfer at 944 Mbit/s and 0 of 36 QUIC connects failed; the answers take at most 15 bytes of upload for each 100 bytes of the flood, about 12 Mbit/s at 10 000 a second over IPv4, and while the upload is full at most 160 of them wait and the oldest gives way to a new one, so on an upload below about 50 Mbit/s that a transfer fills, such a flood makes some new QUIC connects fail; a source with a real address still makes the node pay an X25519 key agreement, an ML-KEM-768 encapsulation and a P-256 signature for each handshake, and only the firewall rule of the node guide limits that, at 50 Initials a second (burst 100) from one IPv4 address or IPv6 /56, but not for a sender on the same machine, whose packets can pass the rule as one; QUIC handshakes have 256 slots of their own, 8 for each source, each held for up to 5 s, so 32 real addresses that open about 52 connections a second refuse nearly every new QUIC connection; they take no TCP slot, so new TCP connections are still accepted; up to 256 Initials wait to be answered and the ones above that are dropped, so a member may have to send its first packet again; to a source it has not checked the node sends less than it received; open connections keep working; limit numbers are the defaults, the 15 bytes, the 12 and 50 Mbit/s, the 52 a second, the 32 addresses and the 5 s are computed, the 10 000 a second numbers are measured";

/// The documents that hold [`SIGNED_QUIC_RESIDUAL`] verbatim, by path from the
/// repository root.
const SIGNED_QUIC_RESIDUAL_HOMES: [&str; 2] =
    ["docs/security/threat-model.md", "docs/guide/node.md"];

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
    let changed = signed.replacen("one short answer", "two short answers", 1);
    assert_ne!(
        changed, signed,
        "the negative control must change something"
    );
    assert_eq!(occurrences_of(signed, &changed), 0);
    assert_eq!(occurrences_of(signed, ""), 0);
}

/// The firewall rule of the guide for a QUIC listener, word for word, as
/// `nft -f` loads it. `e2e/harness/quic_filter.sh` cuts the rule out of the guide
/// and shows what it stops, so a change here needs a run of that script.
const QUIC_FILTER: &str = r"define quic_port = 4001

table inet pigeon_quic {
  set sources_v4 { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 5s; }
  set sources_v6 { type ipv6_addr; size 65536; flags dynamic,timeout; timeout 5s; }

  counter fragments { }
  counter initials { }
  counter over_source_rate { }

  chain initials_in {
    counter name initials
    update @sources_v4 { ip saddr limit rate over 50/second burst 100 packets } counter name over_source_rate drop
    update @sources_v6 { ip6 saddr & ffff:ffff:ffff:ff00:: limit rate over 50/second burst 100 packets } counter name over_source_rate drop
  }

  chain prerouting {
    type filter hook prerouting priority raw; policy accept;
    udp dport $quic_port ip frag-off & 0x2000 != 0 counter name fragments drop
    udp dport $quic_port frag more-fragments 1 counter name fragments drop
    udp dport $quic_port @th,64,8 & 0xb0 == 0x80 goto initials_in
  }
}
";

/// What is wrong with the firewall rule in `guide`.
fn quic_filter_problems(guide: &str) -> Vec<String> {
    let mut found = Vec::new();
    let tables = guide.matches("table inet pigeon_quic {").count();
    if tables != 1 {
        found.push(format!("the guide holds {tables} firewall rules, not 1"));
    }
    if !guide.contains(&format!("\n```\n{QUIC_FILTER}```\n")) {
        found.push("the firewall rule is not the one that was tested".to_owned());
    }
    found
}

#[test]
fn the_guide_holds_the_tested_firewall_rule_for_quic_once() {
    let found = quic_filter_problems(&real_guide());
    assert!(found.is_empty(), "docs/guide/node.md: {found:#?}");
}

#[test]
fn a_firewall_rule_that_is_repeated_or_lacks_any_line_is_reported() {
    let lines: Vec<&str> = QUIC_FILTER.split_inclusive('\n').collect();
    for left_out in 0..lines.len() {
        let mut kept = lines.clone();
        let line = kept.remove(left_out);
        let found = quic_filter_problems(&edited(QUIC_FILTER, &kept.concat()));
        assert!(!found.is_empty(), "nothing reports the lack of `{line}`");
    }
    let twice = edited(QUIC_FILTER, &format!("{QUIC_FILTER}{QUIC_FILTER}"));
    assert!(has_message(
        &quic_filter_problems(&twice),
        "2 firewall rules"
    ));
}

/// The bullet of `adr` that starts with `marker`, white space collapsed: from
/// its `- **` marker to the first blank line, heading or next bullet, which ends
/// a bullet. A bullet can be the last of its section, so ending it at the next
/// bullet alone would read on through the following sections.
fn bullet_in(adr: &str, marker: &str) -> Option<String> {
    let row = &adr[adr.find(marker)?..];
    let end = row
        .find("\n\n")
        .into_iter()
        .chain(row.find("\n#"))
        .chain(row.find("\n- "))
        .min()
        .unwrap_or(row.len());
    Some(row[..end].split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The bullet "Mailbox slots" of `adr`.
fn slots_row_in(adr: &str) -> Option<String> {
    bullet_in(adr, "- **Mailbox slots")
}

/// The text of the ADR row "Mailbox slots" and the tests it names.
fn mailbox_slots_row() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/adr/0021-mailbox-write-permission.md");
    slots_row_in(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_mailbox_slots_row_ends_with_its_own_bullet() {
    let row = mailbox_slots_row();
    assert!(
        row.ends_with("(the same limit `total_bytes` has)."),
        "{row}"
    );
    assert!(!row.contains("Alternatives rejected"), "{row}");
    assert!(row.len() < 3000, "the row read is {} characters", row.len());
}

#[test]
fn a_figure_planted_after_the_row_does_not_satisfy_the_row_pins() {
    let figures = row_fill_figures();
    let planted = figures.join(" ");
    // A row with none of the figures, then a blank line, then a paragraph that
    // has all of them: only the row counts.
    let adr = format!(
        "- **Mailbox slots (x).** no figures here, `a_planted_name` (`crates/node/src/gone.rs`).\n  \
         continued.\n\n## 5. Next section\n\n{planted}\n"
    );
    let row = slots_row_in(&adr).unwrap();
    assert!(row.ends_with("continued."), "{row}");
    assert_eq!(row_fill_problems(&row).len(), figures.len());
    assert_eq!(tests_named_by(&row).len(), 1);
    // The same holds when only a heading, or only the next bullet, ends the row.
    for tail in ["\n## Next\n", "\n- **Other.** "] {
        let adr = format!("- **Mailbox slots (x).** none.{tail}{planted}\n");
        assert_eq!(
            row_fill_problems(&slots_row_in(&adr).unwrap()).len(),
            figures.len()
        );
    }
}

/// A count written the way the ADR writes it: groups of three digits apart by a
/// plain space ("1 024").
fn grouped_by_three(count: u64) -> String {
    let digits = count.to_string();
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(' ');
        }
        grouped.push(digit);
    }
    grouped
}

/// The fill figures of the row "Mailbox slots", derived from the defaults of
/// the `Register` limiter ([`Config::register_rate`]: the rate and the burst of
/// one source prefix), the share of one source prefix of an open node
/// ([`share_of`] at the default divisor) and the slots of the floor.
fn row_fill_figures() -> Vec<String> {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let slots = config.max_total_bytes / MIN_MAILBOX_BYTES;
    let rate = config.register_rate().unwrap();
    let (burst, per_hour) = (u64::from(rate.burst()), u64::from(rate.per_hour()));
    let share = share_of(NonZeroU64::new(slots).unwrap(), PrefixDivisor::DEFAULT);
    // The prefixes that take every slot, each its share.
    let prefixes = slots.div_ceil(share);
    vec![
        format!(
            "holds at most {share} of the {} slots",
            grouped_by_three(slots)
        ),
        format!("{per_hour} an hour after a burst of {burst}"),
        format!(
            "{prefixes} source prefixes ({} / {share})",
            grouped_by_three(slots)
        ),
    ]
}

/// What the row lacks of the fill figures.
fn row_fill_problems(row: &str) -> Vec<String> {
    row_fill_figures()
        .into_iter()
        .filter(|figure| !row.contains(figure.as_str()))
        .map(|figure| format!("the row lacks `{figure}`"))
        .collect()
}

/// Whether the row names the milestone that closes its residual ("Closed in
/// milestone" and a milestone number, then "before Gate M"), so a residual with
/// no closer does not pass.
fn names_a_closing_milestone(row: &str) -> bool {
    const LABEL: &str = "Closed in milestone M";
    row.split(LABEL).skip(1).any(|after| {
        after.starts_with(|c: char| c.is_ascii_digit()) && after.contains("before Gate M")
    })
}

#[test]
fn a_row_without_a_closing_milestone_and_its_gate_is_refused() {
    assert!(!names_a_closing_milestone("Closed in milestone M"));
    assert!(!names_a_closing_milestone("no closer"));
    assert!(!names_a_closing_milestone("Closed in milestone M2.7"));
    assert!(names_a_closing_milestone(
        "Closed in milestone M2.7, before Gate M2"
    ));
}

#[test]
fn the_mailbox_slots_row_states_its_bound_pins_closers_and_acceptance_date() {
    let row = mailbox_slots_row();
    // The bound in numbers of the floor: 1 GiB over 1 MiB.
    assert_eq!(MIN_MAILBOX_BYTES, 1 << 20, "the row says 1 MiB");
    for number in ["1 MiB", "1 024 mailboxes"] {
        assert!(row.contains(number), "the row lacks `{number}`");
    }
    // The fill times come from the defaults of the registration limiter.
    let found = row_fill_problems(&row);
    assert!(found.is_empty(), "{found:#?}");
    // The row carries its fixed acceptance date, with no pending marker and
    // no second acceptance line.
    assert!(row.contains("accepted 2026-11-12;"), "{row}");
    assert!(!row.contains("sign-off pending"), "{row}");
    assert_eq!(
        row.matches("a stated residual; accepted ").count(),
        1,
        "{row}"
    );
    // The residual names the milestones that close it, and the gate that waits
    // on them.
    assert!(names_a_closing_milestone(&row), "{row}");
    assert!(row.contains("Gate M2"), "{row}");
}

#[test]
fn a_fill_time_in_the_row_that_the_limiter_does_not_give_is_reported() {
    let row = mailbox_slots_row();
    for (right, wrong, lacks) in [
        (
            "holds at most 16 of the 1 024 slots",
            "holds at most 12 of the 1 024 slots",
            "holds at most 16 of the 1 024 slots",
        ),
        (
            "64 source prefixes (1 024 / 16)",
            "16 source prefixes (1 024 / 16)",
            "64 source prefixes (1 024 / 16)",
        ),
        (
            "60 an hour after a burst of 64",
            "60 an hour after a burst of 32",
            "60 an hour after a burst of 64",
        ),
        (
            "60 an hour after a burst of 64",
            "6 an hour after a burst of 64",
            "60 an hour after a burst of 64",
        ),
    ] {
        assert!(
            row.contains(right),
            "the control must change the row: {right}"
        );
        let found = row_fill_problems(&row.replace(right, wrong));
        assert!(has_message(&found, lacks), "{found:?}");
    }
}

/// Each test the row names as `` `name` (`path.rs`) ``: its name and its path
/// from the repository root.
fn tests_named_by(row: &str) -> Vec<(String, String)> {
    let parts: Vec<&str> = row.split('`').collect();
    // Odd parts are the text between a pair of backticks.
    (1..parts.len().saturating_sub(2))
        .step_by(2)
        .filter(|&index| {
            parts[index + 1].trim() == "("
                && std::path::Path::new(parts[index + 2])
                    .extension()
                    .is_some_and(|ext| ext == "rs")
        })
        .map(|index| (parts[index].to_owned(), parts[index + 2].to_owned()))
        .collect()
}

/// The tests among `named` that no file holds as a function, each as a message.
fn missing_tests(root: &std::path::Path, named: &[(String, String)]) -> Vec<String> {
    named
        .iter()
        .filter(|(name, file)| {
            std::fs::read_to_string(root.join(file))
                .map_or(true, |source| !source.contains(&format!("fn {name}(")))
        })
        .map(|(name, file)| format!("{file} has no test {name}"))
        .collect()
}

/// The repository root, from the crate directory.
fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn every_test_the_mailbox_slots_row_names_exists() {
    let named = tests_named_by(&mailbox_slots_row());
    // The row names its pins; a row that names none would pass for nothing.
    assert!(named.len() >= 2, "the row names {named:?}");
    let missing = missing_tests(&repository_root(), &named);
    assert!(missing.is_empty(), "{missing:#?}");
}

#[test]
fn a_test_the_row_names_but_no_file_holds_is_reported() {
    let row = mailbox_slots_row();
    let renamed = row.replace(
        "a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below",
        "a_store_that_no_file_defines",
    );
    assert_ne!(renamed, row, "the control must change the row");
    let missing = missing_tests(&repository_root(), &tests_named_by(&renamed));
    assert_eq!(
        missing,
        ["crates/node/tests/integration/registration.rs has no test a_store_that_no_file_defines"]
    );
    // A pin whose file does not exist is reported too.
    let moved = row.replace(
        "crates/node/src/registration/tests.rs",
        "crates/node/src/gone.rs",
    );
    assert_eq!(
        missing_tests(&repository_root(), &tests_named_by(&moved)).len(),
        1
    );
}

/// The text of the ADR row "Key custody".
fn key_custody_row() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/adr/0021-mailbox-write-permission.md");
    bullet_in(&std::fs::read_to_string(path).unwrap(), "- **Key custody").unwrap()
}

/// The bound of the row "Key custody", derived from the defaults of the request
/// limits: what a prober learns of custody is limited by the request rate only.
fn custody_figures() -> Vec<String> {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let rate = u64::from(config.requests_per_second.get());
    let burst = u64::from(config.request_burst.get());
    let prefix = rate * u64::from(config.max_incoming_per_prefix);
    let node = rate * u64::from(config.max_incoming_connections);
    vec![
        format!("per connection {rate} a second after a burst of {burst}"),
        format!("per source prefix {prefix} a second"),
        format!("per node {} a second", grouped_by_three(node)),
    ]
}

#[test]
fn the_key_custody_row_states_its_bound_closer_pin_and_acceptance_date() {
    let row = key_custody_row();
    let missing: Vec<String> = custody_figures()
        .into_iter()
        .filter(|figure| !row.contains(figure.as_str()))
        .collect();
    assert!(missing.is_empty(), "the row lacks {missing:?}");
    // The row carries its acceptance date of 2026-11-11 and no pending marker.
    assert!(row.contains("accepted 2026-11-11"), "{row}");
    assert!(!row.contains("sign-off pending"), "{row}");
    assert!(names_a_closing_milestone(&row), "{row}");
    for closer in ["Gate M2", "t_cust"] {
        assert!(row.contains(closer), "the row lacks `{closer}`");
    }
    // The residual is pinned by a test that exists.
    let named = tests_named_by(&row);
    assert_eq!(named.len(), 1, "the row names {named:?}");
    let missing = missing_tests(&repository_root(), &named);
    assert!(missing.is_empty(), "{missing:#?}");
}

#[test]
fn a_custody_rate_in_the_row_that_the_limits_do_not_give_is_reported() {
    let row = key_custody_row();
    let figures = custody_figures();
    for (right, wrong) in [
        (
            "per source prefix 160 a second",
            "per source prefix 100 a second",
        ),
        ("per node 1 180 a second", "per node 1 000 a second"),
        ("a burst of 20", "a burst of 30"),
    ] {
        assert!(
            row.contains(right),
            "the control must change the row: {right}"
        );
        let changed = row.replace(right, wrong);
        assert!(
            figures
                .iter()
                .any(|figure| !changed.contains(figure.as_str())),
            "{wrong}"
        );
    }
}
