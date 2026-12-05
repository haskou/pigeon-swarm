// SPDX-License-Identifier: AGPL-3.0-only
//! Where a command writes: its notes to standard error and its output to
//! standard output.

use std::io::IsTerminal as _;

use pigeon_sdk::escape_for_terminal;

/// The two writers of a command: `notes` (standard error) for the lines that
/// tell the user what happens, `output` (standard output) for what a script
/// reads. Two fields of one shape, so a call site names which is which.
pub(super) struct Sinks<'a, N, O> {
    pub(super) notes: &'a mut N,
    pub(super) output: &'a mut O,
}

/// What the standard output of a command is, which decides how a received text
/// reaches it ([`OutputKind::write_text`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OutputKind {
    /// A terminal: a text must not move the cursor or erase a line, so it is
    /// shown escaped.
    Terminal,
    /// A pipe or a file: the text goes out byte for byte.
    Pipe,
}

impl OutputKind {
    /// The kind of the standard output of this process.
    pub(super) fn of_stdout() -> Self {
        Self::of_terminal(std::io::stdout().is_terminal())
    }

    /// The kind of an output that `is_terminal` says is a terminal or not.
    pub(super) fn of_terminal(is_terminal: bool) -> Self {
        if is_terminal {
            Self::Terminal
        } else {
            Self::Pipe
        }
    }

    /// Writes the received `text` to `output`: exactly for a pipe, with the
    /// control characters escaped for a terminal ([`escape_for_terminal`]).
    pub(super) fn write_text(
        self,
        output: &mut impl std::io::Write,
        text: &[u8],
    ) -> std::io::Result<()> {
        match self {
            Self::Terminal => output.write_all(escape_for_terminal(text).as_bytes()),
            Self::Pipe => output.write_all(text),
        }
    }

    /// Ends the output of a received `text` once it is written. At a terminal
    /// the stdout is flushed and the true `sender_line` goes to `notes` again,
    /// on a line of its own, so that whatever the text printed (a flood of line
    /// feeds that scrolls the first sender line away, a line that looks like a
    /// sender line) the last line the user reads is the true one. A pipe gets
    /// nothing more.
    pub(super) fn close_text(
        self,
        output: &mut impl std::io::Write,
        notes: &mut impl std::io::Write,
        text: &[u8],
        sender_line: &str,
    ) -> std::io::Result<()> {
        match self {
            Self::Terminal => {
                output.flush()?;
                if !text.is_empty() && !text.ends_with(b"\n") {
                    writeln!(notes)?;
                }
                writeln!(notes, "{sender_line}")
            }
            Self::Pipe => Ok(()),
        }
    }
}
