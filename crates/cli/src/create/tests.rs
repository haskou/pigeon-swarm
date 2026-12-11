// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the terminal side of `create-identity`. A scripted user reads what
//! the program wrote and answers like a person with the paper copy would.

use std::{cell::RefCell, fs, path::PathBuf, rc::Rc};

use pigeon_platform::terminal::TerminalError;

use super::*;
use crate::scripted::Scripted;

/// A stream the test can read back while the program holds it.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn text(&self) -> String {
        String::from_utf8(self.0.borrow().clone()).unwrap()
    }
}

/// Where the seed goes in a test: a file that the program writes through an
/// `UnbufferedStdout`, the way it writes to standard output, and that the test
/// reads back. A `Write` of the test cannot stand in for it: `confirm_identity`
/// takes the concrete type.
struct SeedFile {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl SeedFile {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("seed-output");
        Self {
            _directory: directory,
            path,
        }
    }

    /// The program's side: appends, as a duplicate of standard output would.
    fn output(&self) -> UnbufferedStdout {
        let file = pigeon_test_support::files::open_for_append(&self.path).unwrap();
        UnbufferedStdout::from_file(file)
    }

    fn text(&self) -> String {
        fs::read_to_string(&self.path).unwrap_or_default()
    }
}

/// Answers each question with `answer(seed so far, group asked)`, `rounds`
/// times, then reaches the end of input.
struct ScriptedUser {
    out: PathBuf,
    notes: Shared,
    answers_left: usize,
    wrong_first: bool,
    /// Answer with the group's check letter after its four characters, as a
    /// user who copies the whole group would.
    with_letter: bool,
    asked: usize,
    terminal: bool,
    echoes: Vec<Echo>,
}

impl ScriptedUser {
    fn new(out: &SeedFile, notes: &Shared, answers: usize, wrong_first: bool) -> Self {
        Self {
            out: out.path.clone(),
            notes: notes.clone(),
            answers_left: answers,
            wrong_first,
            with_letter: false,
            asked: 0,
            terminal: false,
            echoes: Vec::new(),
        }
    }

    /// The group the program asked for last, read from the question it wrote,
    /// and the seed block with that number from the last grid it wrote: its
    /// four characters, and its check letter too when `with_letter` is set.
    fn correct_answer(&self) -> String {
        let notes = self.notes.text();
        let question = notes.rsplit("Type group ").next().unwrap();
        let number: usize = question.split_whitespace().next().unwrap().parse().unwrap();
        let grid = fs::read_to_string(&self.out).unwrap();
        let words: Vec<&str> = grid.split_whitespace().collect();
        let last_seed = &words[words.len() - 2 * SEED_GROUP_COUNT..];
        let position = last_seed
            .chunks(2)
            .position(|pair| pair[0] == number.to_string())
            .unwrap();
        let shown = &last_seed[position * 2 + 1];
        let (seed_characters, dash_and_letter) = shown.split_at(SEED_GROUP_LEN);
        if self.with_letter {
            // `abcd-p` as the grid shows it: the dash is a separator.
            format!("{seed_characters}{dash_and_letter}")
        } else {
            seed_characters.to_owned()
        }
    }
}

impl SecretLines for ScriptedUser {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn read_line(
        &mut self,
        line: &mut Vec<u8>,
        _max_len: usize,
        echo: Echo,
    ) -> Result<LineEnd, TerminalError> {
        self.echoes.push(echo);
        if self.answers_left == 0 {
            return Ok(LineEnd::EndOfInput);
        }
        self.answers_left -= 1;
        let answer = if self.wrong_first && self.asked == 0 {
            "!!!!".to_owned()
        } else {
            self.correct_answer()
        };
        self.asked += 1;
        line.extend_from_slice(answer.as_bytes());
        Ok(LineEnd::Newline)
    }
}

#[test]
fn a_seed_is_refused_for_a_standard_output_that_is_not_a_terminal_without_the_flag() {
    let result = check_seed_destination(false, false);
    assert!(matches!(result, Err(CommandError::SeedOutputNotTerminal)));
}

#[test]
fn the_refusal_names_the_flag_that_allows_the_seed_on_a_non_terminal() {
    let shown = CommandError::SeedOutputNotTerminal.to_string();
    assert!(
        shown.contains("--allow-non-terminal-seed-output"),
        "{shown}"
    );
}

#[test]
fn the_flag_lets_the_seed_go_to_a_standard_output_that_is_not_a_terminal() {
    assert!(check_seed_destination(false, true).is_ok());
}

#[test]
fn a_terminal_needs_no_flag_and_the_flag_changes_nothing_there() {
    assert!(check_seed_destination(true, false).is_ok());
    assert!(check_seed_destination(true, true).is_ok());
}

#[test]
fn a_terminal_that_cannot_be_read_without_echo_is_refused_before_any_seed() {
    let result = check_answer_can_be_hidden(true, false);
    assert!(matches!(result, Err(CommandError::HiddenAnswerUnsupported)));
}

#[test]
fn a_terminal_that_can_be_read_without_echo_is_accepted() {
    assert!(check_answer_can_be_hidden(true, true).is_ok());
}

#[test]
fn a_pipe_is_accepted_whether_or_not_the_platform_reads_a_terminal_without_echo() {
    assert!(check_answer_can_be_hidden(false, true).is_ok());
    assert!(check_answer_can_be_hidden(false, false).is_ok());
}

#[test]
fn the_refusal_for_a_terminal_without_hidden_input_says_nothing_was_created() {
    let shown = CommandError::HiddenAnswerUnsupported.to_string();
    assert!(shown.contains("without echo"), "{shown}");
    assert!(shown.contains("nothing was created"), "{shown}");
}

fn seed_words(out: &SeedFile) -> Vec<String> {
    out.text().split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_seed_is_shown_as_sixteen_numbered_groups_of_four_characters_and_a_check_letter() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    let words = seed_words(&out);
    assert_eq!(words.len(), 2 * SEED_GROUP_COUNT);
    for (index, pair) in words.chunks(2).enumerate() {
        assert_eq!(pair[0], (index + 1).to_string());
        let (seed_characters, dash_and_letter) = pair[1].split_at(SEED_GROUP_LEN);
        assert_eq!(dash_and_letter.len(), 2, "a dash and the letter: {pair:?}");
        assert!(dash_and_letter.starts_with('-'), "{pair:?}");
        assert!(
            seed_characters
                .bytes()
                .chain(dash_and_letter.bytes().skip(1))
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
        );
    }
    assert_eq!(
        out.text().lines().count(),
        SEED_GROUP_COUNT / GROUPS_PER_LINE
    );
}

#[test]
fn the_groups_as_shown_are_a_seed_whose_check_letters_hold() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    // What a user types from the paper: the groups with their dashes. The
    // numbers are not part of the seed, so they are left out.
    let words = seed_words(&out);
    let typed: String = words.chunks(2).map(|pair| pair[1].as_str()).collect();

    let seed = pigeon_crypto::seed::Seed::parse_typed(&typed);
    assert!(seed.is_ok(), "{:?}", seed.err());
}

#[test]
fn an_answer_with_the_check_letter_confirms_the_group() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    user.with_letter = true;

    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    assert!(notes.text().contains("Confirmed."));
    assert!(!notes.text().contains("a new one follows"));
}

#[test]
fn the_instructions_ask_for_the_check_letters_to_be_written_down() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    assert!(notes.text().contains("check letter"), "{}", notes.text());
}

#[test]
fn the_screen_before_the_seed_says_where_the_seed_is_kept() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    let expected = "Your recovery seed follows. This screen shows it once. \
The profile keeps a sealed copy that only the unlocked profile can read. \
The paper copy is the one that survives losing this device.\n";
    assert!(notes.text().starts_with(expected), "{}", notes.text());
}

#[test]
fn nothing_but_the_seed_goes_to_the_output_stream() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    for line in out.text().lines() {
        assert_eq!(line.split_whitespace().count(), 2 * GROUPS_PER_LINE);
    }
}

/// The groups as the grid shows them (`abcd-p`), without their numbers.
fn shown_groups(out: &SeedFile) -> Vec<String> {
    seed_words(out)
        .chunks(2)
        .map(|pair| pair[1].clone())
        .collect()
}

// Two seeds are shown (the first answer is wrong), so the notes after a new
// seed are covered too.
#[test]
fn the_notes_hold_no_group_of_the_seed_as_the_grid_shows_it() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 2, true);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    let groups = shown_groups(&out);
    assert_eq!(groups.len(), 2 * SEED_GROUP_COUNT);
    let notes = notes.text();
    for group in &groups {
        assert!(!notes.contains(group.as_str()), "{group} is in the notes");
    }
}

#[test]
fn the_notes_hold_no_line_of_the_seed_grid() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 2, true);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    let shown = out.text();
    let lines: Vec<&str> = shown.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 2 * SEED_GROUP_COUNT / GROUPS_PER_LINE);
    let notes = notes.text();
    for line in lines {
        assert!(
            !notes.contains(line),
            "the grid line {line:?} is in the notes"
        );
    }
}

#[test]
fn a_wrong_answer_discards_the_seed_and_shows_a_new_one() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 2, true);
    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    // Two grids were written, and they are two different seeds.
    let words = seed_words(&out);
    assert_eq!(words.len(), 2 * 2 * SEED_GROUP_COUNT);
    let (first, second) = words.split_at(words.len() / 2);
    assert_ne!(first, second);
    assert!(notes.text().contains("a new one follows"));
}

#[test]
fn the_end_of_input_before_an_answer_is_an_error() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let result = confirm_identity(
        &mut Scripted::piped(b""),
        &mut out.output(),
        &mut notes.clone(),
    );
    assert!(matches!(result, Err(CommandError::NoAnswer)));
}

#[test]
fn the_answer_is_always_asked_for_without_echo() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 2, true);

    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    assert_eq!(user.echoes, [Echo::Hidden, Echo::Hidden]);
}

#[test]
fn on_a_terminal_the_prompt_line_is_ended_because_the_enter_key_is_not_shown() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);
    user.terminal = true;

    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    assert!(
        notes.text().contains("press Enter: \nConfirmed."),
        "{:?}",
        notes.text()
    );
}

#[test]
fn when_input_is_not_a_terminal_no_line_end_is_added_to_the_prompt() {
    let out = SeedFile::new();
    let notes = Shared::default();
    let mut user = ScriptedUser::new(&out, &notes, 1, false);

    confirm_identity(&mut user, &mut out.output(), &mut notes.clone()).unwrap();

    assert!(
        notes.text().contains("press Enter: Confirmed."),
        "{:?}",
        notes.text()
    );
}

#[test]
fn a_cancelled_prompt_is_a_prompt_error() {
    struct Cancelling;
    impl SecretLines for Cancelling {
        fn is_terminal(&self) -> bool {
            true
        }
        fn read_line(
            &mut self,
            _: &mut Vec<u8>,
            _: usize,
            _: Echo,
        ) -> Result<LineEnd, TerminalError> {
            Err(TerminalError::Cancelled)
        }
    }
    let out = SeedFile::new();
    let result = confirm_identity(&mut Cancelling, &mut out.output(), &mut Shared::default());
    assert!(matches!(
        result,
        Err(CommandError::Prompt(TerminalError::Cancelled))
    ));
}

#[test]
fn an_answer_line_loses_its_carriage_return() {
    let answer = read_answer(&mut Scripted::piped(b"abcd\r\n"))
        .unwrap()
        .unwrap();
    assert_eq!(answer.as_slice(), b"abcd");
}

#[test]
fn a_last_line_without_a_newline_is_an_answer() {
    let answer = read_answer(&mut Scripted::piped(b"abcd")).unwrap().unwrap();
    assert_eq!(answer.as_slice(), b"abcd");
}

#[test]
fn an_empty_input_has_no_answer() {
    assert!(read_answer(&mut Scripted::piped(b"")).unwrap().is_none());
}

#[test]
fn a_line_over_the_limit_is_a_wrong_answer_and_is_read_to_its_end() {
    let mut text = vec![b'a'; MAX_ANSWER_BYTES * 3];
    text.extend_from_slice(b"\nnext\n");
    let mut input = Scripted::piped(&text);
    let first = read_answer(&mut input).unwrap().unwrap();
    assert!(first.is_empty());
    let second = read_answer(&mut input).unwrap().unwrap();
    assert_eq!(second.as_slice(), b"next");
}

#[test]
fn a_line_of_exactly_the_limit_is_kept() {
    let mut text = vec![b'a'; MAX_ANSWER_BYTES];
    text.push(b'\n');
    let answer = read_answer(&mut Scripted::piped(&text)).unwrap().unwrap();
    assert_eq!(answer.len(), MAX_ANSWER_BYTES);
}

#[test]
fn a_line_of_exactly_the_limit_before_a_carriage_return_is_kept() {
    let mut text = vec![b'a'; MAX_ANSWER_BYTES];
    text.extend_from_slice(b"\r\n");
    let answer = read_answer(&mut Scripted::piped(&text)).unwrap().unwrap();
    assert_eq!(answer.len(), MAX_ANSWER_BYTES);
}
