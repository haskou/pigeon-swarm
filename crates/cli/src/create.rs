// SPDX-License-Identifier: AGPL-3.0-only
//! The terminal side of `create-identity`: show the seed once, ask for one
//! group of it back, and start again with a new seed after a wrong answer
//! (spec section 3.5, ADR 0001 section 2.5).
//!
//! The seed is written to the output stream straight from the borrowed text,
//! in groups, and never to the log. In production the stream is
//! `pigeon_platform::terminal::UnbufferedStdout`, a duplicate of the standard
//! output descriptor written with `write(2)`: the `LineWriter` of
//! `std::io::stdout()` would keep a copy of the bytes that pass through it, and
//! nothing wipes that (PS-409). A standard output that is not a terminal is
//! refused unless the caller allows it ([`check_seed_destination`]), because a
//! file or a pipe keeps the seed where this program cannot reach it. The
//! answer is not shown as it is typed and goes through no buffer of `std`: it
//! is read without echo straight from standard input (PS-408,
//! `pigeon_platform::terminal`). What is
//! said to the user (the instructions, the question) goes to the other stream
//! (standard error), so the output of a run that is piped holds the seed and
//! nothing else.

use std::io::Write;

use pigeon_platform::terminal::{Echo, LineEnd, SecretLines, UnbufferedStdout};
use pigeon_sdk::{
    Confirmation, ConfirmedIdentity, PendingIdentity, SEED_GROUP_COUNT, SEED_GROUP_LEN,
    begin_identity,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::commands::CommandError;

/// Seed groups shown on one line.
const GROUPS_PER_LINE: usize = 4;

/// Characters of one group in the text the SDK shows: its seed characters,
/// then its check letter (spec §3.13.3).
const DISPLAYED_GROUP_LEN: usize = SEED_GROUP_LEN + 1;

/// What stands between a group's seed characters and its check letter on the
/// screen. A hyphen is a separator of the typed-seed rules (ADR 0001 section
/// 2.2), so the line can be typed back with or without it.
const LETTER_SEPARATOR: u8 = b'-';

/// Most bytes of one answer. The group is four characters, or five with its
/// check letter; the rest is room for the separators and case that the
/// typed-seed rules accept (ADR 0001 section 2.2). A longer line is a wrong
/// answer.
const MAX_ANSWER_BYTES: usize = 64;

/// What is said before the seed.
const BEFORE_THE_SEED: &str = "Your recovery seed follows. This screen shows it once. The profile keeps a sealed copy that only the unlocked profile can read. The paper copy is the one that survives losing this device.\n\
Write it on paper now, every group with the check letter after its dash. Anyone who has it controls the account, and nobody can recover it for you.\n\
The check letters let `recover` name a group you copied wrong.\n";

/// Decides whether the seed may go to this standard output: a terminal always,
/// anything else only with `--allow-non-terminal-seed-output`.
///
/// # Errors
/// [`CommandError::SeedOutputNotTerminal`] for a standard output that is not a
/// terminal when `allow_non_terminal` is false.
pub fn check_seed_destination(
    stdout_is_terminal: bool,
    allow_non_terminal: bool,
) -> Result<(), CommandError> {
    if stdout_is_terminal || allow_non_terminal {
        Ok(())
    } else {
        Err(CommandError::SeedOutputNotTerminal)
    }
}

/// Decides whether the answer to the seed question can be typed: standard input
/// that is a terminal needs a platform that reads a terminal without echo
/// (`hidden_input_supported`, false on a Windows console today). Without it the
/// answer read would fail after the seed was shown, for nothing, so the run is
/// refused before the password and the seed.
///
/// # Errors
/// [`CommandError::HiddenAnswerUnsupported`] for a terminal that cannot be
/// read without echo.
pub fn check_answer_can_be_hidden(
    stdin_is_terminal: bool,
    hidden_input_supported: bool,
) -> Result<(), CommandError> {
    if stdin_is_terminal && !hidden_input_supported {
        Err(CommandError::HiddenAnswerUnsupported)
    } else {
        Ok(())
    }
}

/// Shows `pending`'s seed once on `out`, as numbered groups.
///
/// `out` is the concrete [`UnbufferedStdout`], not any `Write`: a caller that
/// passes `std::io::stdout().lock()` does not compile, so the seed cannot go
/// back through the `LineWriter` of `std` by a refactor (PS-409).
fn show_seed(
    pending: &mut PendingIdentity,
    out: &mut UnbufferedStdout,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    notes.write_all(BEFORE_THE_SEED.as_bytes())?;
    pending.expose_for_display(|seed| write_groups(out, seed))??;
    out.flush()?;
    Ok(())
}

/// Writes the 80 characters of the SDK's display text as numbered groups, four
/// groups a line: the number, the four seed characters, a dash, the check
/// letter (`3 abcd-p`). The SDK's display text is always
/// [`SEED_GROUP_COUNT`] whole groups of [`DISPLAYED_GROUP_LEN`] characters
/// (`PendingIdentity::expose_for_display`), so every group is whole.
fn write_groups(out: &mut impl Write, displayed: &str) -> std::io::Result<()> {
    let line_len = DISPLAYED_GROUP_LEN * GROUPS_PER_LINE;
    for (line, chunk) in displayed.as_bytes().chunks(line_len).enumerate() {
        let (groups, _) = chunk.as_chunks::<DISPLAYED_GROUP_LEN>();
        for (column, group) in groups.iter().enumerate() {
            let number = line * GROUPS_PER_LINE + column + 1;
            if column > 0 {
                out.write_all(b"  ")?;
            }
            write!(out, "{number:>2} ")?;
            let [seed_characters @ .., letter] = group;
            out.write_all(seed_characters)?;
            out.write_all(&[LETTER_SEPARATOR, *letter])?;
        }
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Reads one answer line, without its line end and without echo. `None` at the
/// end of input. A line over [`MAX_ANSWER_BYTES`] is read to its end and
/// returned empty, so it counts as a wrong answer and the rest of it is not
/// left for the next read.
fn read_answer(input: &mut impl SecretLines) -> Result<Option<Zeroizing<Vec<u8>>>, CommandError> {
    // Room for the carriage return of a line that ends in CR LF.
    let limit = MAX_ANSWER_BYTES + 1;
    let mut line = Zeroizing::new(Vec::with_capacity(limit));
    let end = input.read_line(&mut line, limit, Echo::Hidden)?;
    if end == LineEnd::TooLong {
        return Ok(Some(line));
    }
    if end == LineEnd::EndOfInput && line.is_empty() {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > MAX_ANSWER_BYTES {
        line.zeroize();
    }
    Ok(Some(line))
}

/// Makes seeds until the user retypes the asked group of one, then returns the
/// confirmed seed, which still needs its profile.
///
/// # Errors
/// [`CommandError::NoAnswer`] when the input ends before an answer,
/// [`CommandError::Terminal`] when a stream fails, [`CommandError::Prompt`]
/// when the answer cannot be read or the user cancels, [`CommandError::Sdk`]
/// when the seed cannot be made.
pub fn confirm_identity(
    input: &mut impl SecretLines,
    out: &mut UnbufferedStdout,
    notes: &mut impl Write,
) -> Result<ConfirmedIdentity, CommandError> {
    loop {
        let mut pending = begin_identity()?;
        show_seed(&mut pending, out, notes)?;
        let group = pending.confirmation_group();
        write!(
            notes,
            "Type group {} of the seed (the block numbered {} above, with or without its check letter) and press Enter: ",
            group + 1,
            group + 1
        )?;
        notes.flush()?;
        let answer = read_answer(input);
        if input.is_terminal() {
            // The user could not see their own Enter, so end the prompt line.
            writeln!(notes)?;
        }
        let answer = answer?.ok_or(CommandError::NoAnswer)?;
        // Not UTF-8 is not an answer: the empty text is a wrong one.
        let answer = std::str::from_utf8(&answer).unwrap_or_default();
        match pending.confirm(answer)? {
            Confirmation::Confirmed(identity) => {
                writeln!(notes, "Confirmed.")?;
                return Ok(*identity);
            }
            Confirmation::WrongAnswer => {
                writeln!(
                    notes,
                    "That is not the group asked for. That seed is discarded; a new one follows.\n"
                )?;
            }
        }
    }
}

const _: () = assert!(SEED_GROUP_COUNT == 16 && SEED_GROUP_COUNT.is_multiple_of(GROUPS_PER_LINE));

#[cfg(test)]
mod tests;
