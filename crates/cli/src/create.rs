// SPDX-License-Identifier: AGPL-3.0-only
//! The terminal side of `create-identity`: show the seed once, ask for one
//! group of it back, and start again with a new seed after a wrong answer
//! (spec section 3.5, ADR 0001 section 2.5).
//!
//! The seed is written to the output stream (standard output in production)
//! straight from the borrowed text, in groups, and never to the log. This
//! program makes no second copy of it, but the standard library does: the
//! standard output `LineWriter` keeps a copy of the bytes that pass through it,
//! and nothing wipes that (follow-up card PS-409). The answer is not shown as
//! it is typed and goes through no buffer of `std`: it is read without echo
//! straight from standard input (PS-408, `pigeon_platform::terminal`). What is
//! said to the user (the instructions, the question) goes to the other stream
//! (standard error), so the output of a run that is piped holds the seed and
//! nothing else.

use std::io::Write;

use pigeon_platform::terminal::{Echo, LineEnd, SecretLines};
use pigeon_sdk::{
    Confirmation, ConfirmedIdentity, PendingIdentity, SEED_GROUP_COUNT, SEED_GROUP_LEN,
    begin_identity,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::commands::CommandError;

/// Seed groups shown on one line.
const GROUPS_PER_LINE: usize = 4;

/// Most bytes of one answer. The group is four characters; the rest is room
/// for the separators and case that the typed-seed rules accept (ADR 0001
/// section 2.2). A longer line is a wrong answer.
const MAX_ANSWER_BYTES: usize = 64;

/// What is said before the seed.
const BEFORE_THE_SEED: &str = "Your recovery seed follows. It is shown once and is not kept anywhere.\n\
Write it on paper now. Anyone who has it controls the account, and nobody can recover it for you.\n";

/// Shows `pending`'s seed once on `out`, as numbered groups.
fn show_seed(
    pending: &mut PendingIdentity,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    notes.write_all(BEFORE_THE_SEED.as_bytes())?;
    pending.expose_for_display(|seed| write_groups(out, seed))??;
    out.flush()?;
    Ok(())
}

/// Writes the 64 characters as numbered groups of four, four groups a line.
fn write_groups(out: &mut impl Write, seed: &str) -> std::io::Result<()> {
    let line_len = SEED_GROUP_LEN * GROUPS_PER_LINE;
    for (line, chunk) in seed.as_bytes().chunks(line_len).enumerate() {
        for (column, group) in chunk.chunks(SEED_GROUP_LEN).enumerate() {
            let number = line * GROUPS_PER_LINE + column + 1;
            if column > 0 {
                out.write_all(b"  ")?;
            }
            write!(out, "{number:>2} ")?;
            out.write_all(group)?;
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
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<ConfirmedIdentity, CommandError> {
    loop {
        let mut pending = begin_identity()?;
        show_seed(&mut pending, out, notes)?;
        let group = pending.confirmation_group();
        write!(
            notes,
            "Type group {} of the seed (the block numbered {} above) and press Enter: ",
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
