// SPDX-License-Identifier: AGPL-3.0-only
//! Harness fault H1 (`docs/security/fuzzing.md`, "Harness faults"): a signal that interrupts a socket
//! call of the fake bus is neither an input nor a reply, so the bus makes the call again and an honest
//! connection is served whole. The readers here return `Interrupted` before every chunk, as a read
//! under a socket timeout does when libFuzzer's `SIGALRM` handler runs on the bus thread.

use std::io::{self, Read};

use pigeon_fuzz::fake_bus::read_sasl_lines;
use pigeon_fuzz::frame::FrameReader;
use pigeon_fuzz::reply_target;
use pigeon_fuzz::seeds::{self, HARNESS_FAULT_H1_INPUT};
use pigeon_fuzz::signals::read_past_signals;
use zbus::wire::Endian;

/// A reader of `bytes` that fails with `Interrupted` before every chunk of at most `chunk` bytes.
struct InterruptedBeforeEveryChunk {
    bytes: Vec<u8>,
    position: usize,
    chunk: usize,
    interrupt_next: bool,
}

impl InterruptedBeforeEveryChunk {
    fn new(bytes: &[u8], chunk: usize) -> Self {
        Self {
            bytes: bytes.to_vec(),
            position: 0,
            chunk,
            interrupt_next: true,
        }
    }
}

impl Read for InterruptedBeforeEveryChunk {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupt_next = true;
        let rest = &self.bytes[self.position..];
        let length = rest.len().min(self.chunk).min(buffer.len());
        buffer[..length].copy_from_slice(&rest[..length]);
        self.position += length;
        Ok(length)
    }
}

/// The SASL lines `zbus` 6.2.1 sends at once (`connection/handshake/client.rs`, `send_commands`), then
/// the start of its `Hello`.
const CLIENT_LINES: &[u8] = b"\0AUTH EXTERNAL 31303030\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n";
const AFTER_THE_LINES: &[u8] = b"l\x01\x00\x01";

#[test]
fn an_interrupted_read_is_made_again_and_returns_the_bytes() {
    let mut reader = InterruptedBeforeEveryChunk::new(b"bytes", 16);
    let mut buffer = [0_u8; 16];
    let read = read_past_signals(&mut reader, &mut buffer).expect("the bytes after the signal");
    assert_eq!(&buffer[..read], b"bytes");
}

#[test]
fn an_error_other_than_an_interrupt_ends_the_read() {
    struct Refusing;
    impl Read for Refusing {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    let mut buffer = [0_u8; 4];
    let read = read_past_signals(&mut Refusing, &mut buffer);
    assert_eq!(
        read.map_err(|error| error.kind()),
        Err(io::ErrorKind::ConnectionReset)
    );
}

#[test]
fn the_sasl_lines_are_read_whole_past_interrupted_reads() {
    let mut reader = InterruptedBeforeEveryChunk::new(&[CLIENT_LINES, AFTER_THE_LINES].concat(), 5);
    let (lines, rest) =
        read_sasl_lines(&mut reader).expect("the lines up to BEGIN, past every signal");
    assert_eq!(lines, CLIENT_LINES);
    assert_eq!(rest, AFTER_THE_LINES);
}

#[test]
fn a_frame_is_read_whole_past_interrupted_reads() {
    for endian in [Endian::Little, Endian::Big] {
        for frame in seeds::reply_frames(endian).expect("the reply frames of the seeds") {
            let bytes = frame.data().to_vec();
            let mut frames =
                FrameReader::new(InterruptedBeforeEveryChunk::new(&bytes, 7), Vec::new());
            let read = frames.next_frame().expect("the frame, past every signal");
            assert_eq!(read, Some(bytes));
            assert_eq!(frames.next_frame().expect("a clean end"), None);
        }
    }
}

#[test]
fn the_input_of_harness_fault_h1_is_a_reply_seed() {
    let reply_seeds = seeds::reply_seeds().expect("the reply seeds");
    assert!(
        reply_seeds
            .iter()
            .any(|seed| seed == HARNESS_FAULT_H1_INPUT)
    );
}

#[test]
fn the_input_of_harness_fault_h1_runs_the_honest_chain_and_breaches_no_oracle() {
    reply_target::init();
    let executed = reply_target::execute(HARNESS_FAULT_H1_INPUT).expect("a create input");
    if let Err(breach) = reply_target::judge(&executed) {
        breach.raise();
    }
    assert!(
        executed.recorded.is_some(),
        "the honest prepare of the create chain recorded a name"
    );
}
