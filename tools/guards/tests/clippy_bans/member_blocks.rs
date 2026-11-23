// SPDX-License-Identifier: AGPL-3.0-only
//! The hand-written blocks of the member configuration files: the file bans and the attempt bans,
//! their markers, their order and their byte equality in every member that holds both, with a
//! planted refusal for each way a block can be wrong; and the rule on the repository.

use crate::fixture::{member_configuration, repository_root};
use pigeon_guards::clippybans::{ARRAY_KEYS, parse_config};
use pigeon_guards::{Options, Rule, check_workspace};
use std::collections::BTreeSet;

#[test]
fn the_repository_satisfies_the_clippy_ban_rule() {
    let report = check_workspace(
        &repository_root().join("Cargo.toml"),
        &Options {
            require_all_members: true,
            ..Options::default()
        },
    )
    .expect("the guards run on the repository");
    let broken: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyBans)
        .map(ToString::to_string)
        .collect();
    assert!(broken.is_empty(), "{}", broken.join("\n"));
    assert_eq!(
        report.clippy_configs_checked,
        report.members.len() + 1,
        "the root file and one file per member are compared"
    );
}

// ---- PS-868 (SL-HOLD-PS868): the hand-written block of file bans ----

/// The line that opens the block of file bans in a member configuration file.
const FILE_BAN_BEGIN: &str = "  # ---- PS-868 file bans: begin";
/// The line that closes it.
const FILE_BAN_END: &str = "  # ---- PS-868 file bans: end ----";
/// The member whose configuration file holds the block the fixture is judged by.
pub(super) const BLOCK_MEMBER_DIRECTORY: &str = "crates/sdk";

// ---- PS-967 (SL-HOLD-PS967 8/6): the block of attempt bans ----

/// The line that opens the block of attempt bans, the line right after
/// [`FILE_BAN_END`] in every member file of [`ATTEMPT_BAN_MEMBERS`].
const ATTEMPT_BAN_BEGIN: &str = "  # ---- PS-967 attempt bans: begin";
/// The line that closes it.
const ATTEMPT_BAN_END: &str = "  # ---- PS-967 attempt bans: end ----";
/// The members whose configuration file holds both blocks; the attempt block of
/// each is byte-equal to the one of [`BLOCK_MEMBER_DIRECTORY`].
const ATTEMPT_BAN_MEMBERS: [&str; 7] = [
    "crates/cli",
    "crates/core",
    "crates/crypto",
    "crates/node",
    "crates/sdk-node",
    "crates/sdk",
    "apps/client",
];

/// The text between the marker lines of the PS-868 block and of the PS-967 block
/// of a member configuration, each line followed by a newline.
struct BanBlocks {
    file_bans: String,
    attempt_bans: String,
}

/// The line indices `(begin, end)` of the one block of `name` in `lines`, or what
/// is wrong with its markers.
pub(super) fn marker_lines(
    lines: &[&str],
    (begin, end): (&str, &str),
    name: &str,
) -> Result<(usize, usize), String> {
    let indices = |is_marker: &dyn Fn(&str) -> bool| -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| is_marker(line))
            .map(|(index, _)| index)
            .collect()
    };
    let begins = indices(&|line| line.starts_with(begin));
    let ends = indices(&|line| line == end);
    match (begins.as_slice(), ends.as_slice()) {
        ([], []) => Err(format!("the {name} block is missing")),
        ([], [_, ..]) => Err(format!("the {name} block is closed before it is opened")),
        ([_, _, ..], _) => Err(format!("the {name} block is opened twice")),
        ([_], []) => Err(format!("the {name} block is never closed")),
        ([_], [_, _, ..]) => Err(format!("the {name} block is closed twice")),
        ([opened], [closed]) if closed < opened => {
            Err(format!("the {name} block is closed before it is opened"))
        }
        ([opened], [closed]) => Ok((*opened, *closed)),
    }
}

/// The lines strictly between `begin` and `end`, each followed by a newline.
pub(super) fn body(lines: &[&str], (begin, end): (usize, usize)) -> String {
    lines[begin + 1..end]
        .iter()
        .flat_map(|line| [*line, "\n"])
        .collect()
}

/// Both blocks of a member configuration `text`, or what is wrong with their
/// markers or their order: the PS-967 block opens on the line right after the
/// PS-868 block closes.
fn ban_blocks(text: &str) -> Result<BanBlocks, String> {
    let lines: Vec<&str> = text.lines().collect();
    let file_bans = marker_lines(&lines, (FILE_BAN_BEGIN, FILE_BAN_END), "PS-868")?;
    let attempt_bans = marker_lines(&lines, (ATTEMPT_BAN_BEGIN, ATTEMPT_BAN_END), "PS-967")?;
    if attempt_bans.0 < file_bans.1 {
        return Err("the PS-967 block opens before the PS-868 block closes".to_owned());
    }
    if attempt_bans.0 != file_bans.1 + 1 {
        return Err("a line stands between the PS-868 end and the PS-967 begin".to_owned());
    }
    Ok(BanBlocks {
        file_bans: body(&lines, file_bans),
        attempt_bans: body(&lines, attempt_bans),
    })
}

/// The `(path, reason)` entries of a block body.
pub(super) fn block_entries(body: &str) -> Vec<(String, String)> {
    let config = parse_config(&format!("{} = [\n{body}]\n", ARRAY_KEYS.0))
        .unwrap_or_else(|problem| panic!("the block does not parse: {problem:?}"));
    config
        .methods
        .shared
        .into_iter()
        .map(|entry| (entry.path, entry.reason))
        .collect()
}

/// The paths named twice, within one block or across the two, one line each.
fn duplicate_path_problems(blocks: &BanBlocks) -> Vec<String> {
    let mut seen = BTreeSet::new();
    block_entries(&blocks.file_bans)
        .into_iter()
        .chain(block_entries(&blocks.attempt_bans))
        .filter(|(path, _)| !seen.insert(path.clone()))
        .map(|(path, _)| format!("a path is named twice: {path}"))
        .collect()
}

/// The members of `members` (`(directory, text)`) whose blocks are malformed or
/// out of order, name a path twice, or whose PS-967 block is not byte-equal to the
/// one of [`BLOCK_MEMBER_DIRECTORY`], one line each.
fn attempt_ban_problems(members: &[(&str, String)]) -> Vec<String> {
    let reference = members
        .iter()
        .find(|(directory, _)| *directory == BLOCK_MEMBER_DIRECTORY)
        .and_then(|(_, text)| ban_blocks(text).ok())
        .map(|blocks| blocks.attempt_bans);
    let mut problems = Vec::new();
    for (directory, text) in members {
        match ban_blocks(text) {
            Err(problem) => problems.push(format!("{directory}: {problem}")),
            Ok(blocks) => {
                problems.extend(
                    duplicate_path_problems(&blocks)
                        .into_iter()
                        .map(|problem| format!("{directory}: {problem}")),
                );
                if reference.as_ref() != Some(&blocks.attempt_bans) {
                    problems.push(format!(
                        "{directory}: the PS-967 block differs from the one of {BLOCK_MEMBER_DIRECTORY}"
                    ));
                }
            }
        }
    }
    problems
}

/// The entries of both blocks of `text`, PS-868 first: the bans the fixture
/// member `file-bans` is judged by.
pub(super) fn file_ban_block(text: &str) -> Vec<(String, String)> {
    let blocks = ban_blocks(text).unwrap_or_else(|problem| panic!("{problem}"));
    let mut entries = block_entries(&blocks.file_bans);
    entries.extend(block_entries(&blocks.attempt_bans));
    entries
}

/// The texts of every member of [`ATTEMPT_BAN_MEMBERS`].
fn attempt_ban_member_texts() -> Vec<(&'static str, String)> {
    ATTEMPT_BAN_MEMBERS
        .iter()
        .map(|directory| (*directory, member_configuration(directory)))
        .collect()
}

/// `text` with the line `from` replaced by the lines `to` (no line when empty).
fn with_line_replaced(text: &str, from: &str, to: &[&str]) -> String {
    assert!(
        text.contains(from),
        "the line to plant over is missing: {from}"
    );
    text.lines()
        .flat_map(|line| {
            if line == from {
                to.to_vec()
            } else {
                vec![line]
            }
        })
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The sdk member configuration with `text` in place of its own, the six others
/// read from the repository.
fn with_sdk_text(text: &str) -> Vec<(&'static str, String)> {
    with_member_text(BLOCK_MEMBER_DIRECTORY, |_| text.to_owned())
}

#[test]
fn every_member_holds_the_attempt_bans_right_after_the_file_bans() {
    let members = attempt_ban_member_texts();
    assert_eq!(members.len(), 7);

    let problems = attempt_ban_problems(&members);

    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The lines of the PS-967 block of the sdk member file, markers included.
fn attempt_block_lines(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let (begin, end) = marker_lines(&lines, (ATTEMPT_BAN_BEGIN, ATTEMPT_BAN_END), "PS-967")
        .expect("the real sdk block");
    lines[begin..=end]
        .iter()
        .map(|line| (*line).to_owned())
        .collect()
}

/// Negative controls of SL-HOLD-PS967 8/6 cases 1, 2, 4 and 5: each planted text
/// goes through the parser; no real file is edited.
#[test]
fn a_misplaced_or_diverging_attempt_block_is_refused() {
    let sdk = member_configuration(BLOCK_MEMBER_DIRECTORY);
    let block = attempt_block_lines(&sdk);
    let block: Vec<&str> = block.iter().map(String::as_str).collect();
    let (begin, end) = (block[0], block[block.len() - 1]);
    let first_ban = block[1];
    let first_file_ban = sdk
        .lines()
        .skip_while(|line| !line.starts_with(FILE_BAN_BEGIN))
        .nth(1)
        .expect("a PS-868 entry");
    let file_begin = sdk
        .lines()
        .find(|line| line.starts_with(FILE_BAN_BEGIN))
        .expect("the PS-868 begin");
    let without_block = block
        .iter()
        .skip(1)
        .fold(with_line_replaced(&sdk, begin, &[]), |text, line| {
            with_line_replaced(&text, line, &[])
        });
    let mut block_then_file_begin = block.clone();
    block_then_file_begin.push(file_begin);
    let mut file_begin_then_block = vec![file_begin];
    file_begin_then_block.extend(&block);
    let refused = [
        // Case 1: missing, opened twice, never closed, closed before opened.
        (without_block.clone(), "the PS-967 block is missing"),
        (
            with_line_replaced(&sdk, begin, &[begin, begin]),
            "the PS-967 block is opened twice",
        ),
        (
            with_line_replaced(&sdk, end, &[]),
            "the PS-967 block is never closed",
        ),
        (
            with_line_replaced(&with_line_replaced(&sdk, end, &[]), begin, &[end, begin]),
            "the PS-967 block is closed before it is opened",
        ),
        // Case 2: before the PS-868 end, nested in it, a line between.
        (
            with_line_replaced(&without_block, file_begin, &block_then_file_begin),
            "the PS-967 block opens before the PS-868 block closes",
        ),
        (
            with_line_replaced(&without_block, file_begin, &file_begin_then_block),
            "the PS-967 block opens before the PS-868 block closes",
        ),
        (
            with_line_replaced(&sdk, begin, &["  # a line between", begin]),
            "a line stands between the PS-868 end and the PS-967 begin",
        ),
        // Case 4: one path in both blocks, a path twice in one.
        (
            with_line_replaced(&sdk, first_ban, &[first_ban, first_file_ban]),
            "a path is named twice: ",
        ),
        (
            with_line_replaced(&sdk, first_ban, &[first_ban, first_ban]),
            "a path is named twice: ",
        ),
    ];
    for (text, expected) in refused {
        let problems = attempt_ban_problems(&with_sdk_text(&text));
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with(&format!("crates/sdk: {expected}"))),
            "{expected}: {problems:?}"
        );
    }

    // Case 1 in each other member (the block missing there), and case 5: one
    // member whose block differs by one byte of a reason.
    let one_byte_off = first_ban.replacen("only", "Only", 1);
    for directory in ATTEMPT_BAN_MEMBERS {
        if directory == BLOCK_MEMBER_DIRECTORY {
            continue;
        }
        let missing = with_member_text(directory, |text| {
            block.iter().fold(text.to_owned(), |text, line| {
                with_line_replaced(&text, line, &[])
            })
        });
        assert_eq!(
            attempt_ban_problems(&missing),
            [format!("{directory}: the PS-967 block is missing")]
        );
        let diverging = with_member_text(directory, |text| {
            with_line_replaced(text, first_ban, &[&one_byte_off])
        });
        assert_eq!(
            attempt_ban_problems(&diverging),
            [format!(
                "{directory}: the PS-967 block differs from the one of {BLOCK_MEMBER_DIRECTORY}"
            )]
        );
    }
}

/// The texts of every member of [`ATTEMPT_BAN_MEMBERS`], the one of `directory`
/// passed through `plant`.
fn with_member_text(
    directory: &str,
    plant: impl Fn(&str) -> String,
) -> Vec<(&'static str, String)> {
    attempt_ban_member_texts()
        .into_iter()
        .map(|(member, text)| {
            if member == directory {
                (member, plant(&text))
            } else {
                (member, text)
            }
        })
        .collect()
}
