// SPDX-License-Identifier: AGPL-3.0-only
//! The blocking calls of the fake bus, made again when a signal interrupts them.
//!
//! libFuzzer catches `SIGALRM`, the timer of its `-timeout` (every 16 seconds under `-timeout=30`), with
//! a handler installed without `SA_RESTART`, and every socket of the fake bus has a read and a write
//! timeout. A socket call under such a timeout fails with `EINTR` when a signal is handled on its
//! thread, whatever `SA_RESTART` says (signal(7), "Interruption of system calls and library functions
//! by signal handlers"). Taken as the end of the connection, one such read dropped an honest connection
//! half way through its handshake, and the honest prepare of the create chain failed: harness fault H1
//! (`docs/security/fuzzing.md`, "Harness faults"). A signal is neither an input nor a reply, so the
//! fake bus makes every such call again; the timeouts of the sockets still bound each wait.
//!
//! `Read::read_exact` and `Write::write_all` of the standard library already make an interrupted call
//! again; the calls here are the ones that do not: a single `read` and a `connect`. The two sends of
//! `fake_bus/sending.rs` make theirs again on `Errno::INTR` the same way.

use std::io::{self, Read};
use std::os::unix::net::{SocketAddr, UnixStream};

/// [`Read::read`] of `reader` into `buffer`, made again for as long as a signal interrupts it.
///
/// # Errors
///
/// The first error of the read that is not [`io::ErrorKind::Interrupted`].
pub fn read_past_signals(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            outcome => return outcome,
        }
    }
}

/// A connection to `address`, made again for as long as a signal interrupts the connect.
///
/// # Errors
///
/// The first error of the connect that is not [`io::ErrorKind::Interrupted`].
pub fn connect_past_signals(address: &SocketAddr) -> io::Result<UnixStream> {
    loop {
        match UnixStream::connect_addr(address) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            outcome => return outcome,
        }
    }
}
