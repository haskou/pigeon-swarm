// SPDX-License-Identifier: AGPL-3.0-only
//! The linking code line of `approve-link` (spec section 3.8.3, parser rule
//! 1): one line of standard input, at most [`MAX_CODE_INPUT_BYTES`] bytes with
//! its line end excluded, the bound of the SDK parser and no copy of it.
//!
//! The line is read one byte at a time, so nothing after it is consumed (the
//! answer and the password follow on the same input). The read stops at the
//! first byte over the bound: the bound plus one byte is all a longer line
//! costs, and the buffer never grows past it. The code is public, but it holds
//! the linking nonce, so the buffer is wiped when dropped (the SDK wipes the
//! text it parses too). A refusal carries nothing of the input (rule 6).

use std::io::{self, Read};

use pigeon_sdk::{LinkingCodeError, linking_code::MAX_CODE_INPUT_BYTES};
use zeroize::Zeroizing;

/// The linking code text the user pasted: valid UTF-8 of at most
/// [`MAX_CODE_INPUT_BYTES`] bytes, its line end removed. Not parsed: the SDK
/// parser is the one reader of a code. No `Debug`, `Display` or `Clone`.
pub struct CodeLine(Zeroizing<String>);

impl CodeLine {
    /// The text, for the SDK parser.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why no code line was read.
#[derive(Debug, thiserror::Error)]
pub enum CodeLineError {
    /// The line is over the bound or is not UTF-8: the SDK's one refusal of a
    /// code, which names no reason and no byte of the input.
    #[error(transparent)]
    NotACode(LinkingCodeError),
    /// Standard input could not be read.
    #[error("cannot read standard input: {0}")]
    Read(#[source] io::Error),
}

/// Reads one code line from `reader` (see the module documentation). A line
/// that ends at the end of input without a line feed is taken as it is; a
/// line feed, or a carriage return and a line feed, ends it and is dropped.
///
/// # Errors
/// [`CodeLineError::NotACode`] for a line over [`MAX_CODE_INPUT_BYTES`] (after
/// exactly one byte over it was read) or that is not UTF-8;
/// [`CodeLineError::Read`] when the read fails.
pub fn read_code_line(reader: &mut impl Read) -> Result<CodeLine, CodeLineError> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_CODE_INPUT_BYTES));
    while let Some(byte) = next_byte(reader)? {
        if byte == b'\n' {
            break;
        }
        if line.len() == MAX_CODE_INPUT_BYTES {
            // The first byte over the bound. Only a carriage return that a
            // line feed ends belongs to the line end, which the bound excludes.
            if byte == b'\r' && next_byte(reader)? == Some(b'\n') {
                break;
            }
            return Err(not_a_code());
        }
        line.push(byte);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let bytes = std::mem::take(&mut *line);
    match String::from_utf8(bytes) {
        Ok(text) => Ok(CodeLine(Zeroizing::new(text))),
        Err(refused) => {
            // The bytes go back into a buffer that is wiped when dropped.
            drop(Zeroizing::new(refused.into_bytes()));
            Err(not_a_code())
        }
    }
}

/// The SDK's one refusal of a text that is not a linking code.
const fn not_a_code() -> CodeLineError {
    CodeLineError::NotACode(LinkingCodeError::NotALinkingCode)
}

/// One byte of `reader`, `None` at the end of input.
fn next_byte(reader: &mut impl Read) -> Result<Option<u8>, CodeLineError> {
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(CodeLineError::Read(error)),
        }
    }
}
