// SPDX-License-Identifier: AGPL-3.0-only
//! A scripted standard input for the tests: bytes that are, or are not, a
//! terminal, and a record of how each line was asked for. The real terminal
//! behaviour is tested in `pigeon_platform::terminal`, on a pseudo-terminal.

use std::io::Read;

use pigeon_platform::terminal::{Echo, LineEnd, SecretLines, TerminalError};

/// Standard input as a test sees it.
pub struct Scripted {
    data: Vec<u8>,
    position: usize,
    terminal: bool,
    /// The `echo` argument of each `read_line`, in order.
    pub echoes: Vec<Echo>,
}

impl Scripted {
    /// Input that is a pipe or a file.
    pub fn piped(data: &[u8]) -> Self {
        Self::new(data, false)
    }

    /// Input that is a terminal.
    pub fn terminal(data: &[u8]) -> Self {
        Self::new(data, true)
    }

    fn new(data: &[u8], terminal: bool) -> Self {
        Self {
            data: data.to_vec(),
            position: 0,
            terminal,
            echoes: Vec::new(),
        }
    }

    /// A refused line is cleared, like the real port does.
    fn finish(line: &mut Vec<u8>, too_long: bool, end: LineEnd) -> LineEnd {
        if too_long {
            line.clear();
            return LineEnd::TooLong;
        }
        end
    }

    /// What has not been read yet.
    pub fn rest(&self) -> &[u8] {
        &self.data[self.position..]
    }
}

impl Read for Scripted {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = buffer.len().min(self.rest().len());
        buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

impl SecretLines for Scripted {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn read_line(
        &mut self,
        line: &mut Vec<u8>,
        max_len: usize,
        echo: Echo,
    ) -> Result<LineEnd, TerminalError> {
        self.echoes.push(echo);
        let mut too_long = false;
        while let Some(&byte) = self.rest().first() {
            self.position += 1;
            if byte == b'\n' {
                return Ok(Self::finish(line, too_long, LineEnd::Newline));
            }
            if line.len() < max_len {
                line.push(byte);
            } else {
                too_long = true;
            }
        }
        Ok(Self::finish(line, too_long, LineEnd::EndOfInput))
    }
}
