// SPDX-License-Identifier: AGPL-3.0-only
//! The writes of the fake bus: `MSG_NOSIGNAL` only, so a client that closed early answers `EPIPE`,
//! never a signal; descriptors by `SCM_RIGHTS` (input byte 0, bit 3).

use std::fs::File;
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use rustix::io::Errno;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, send, sendmsg};

use super::PASSED_DESCRIPTORS;

/// Writes all of `bytes` with `MSG_NOSIGNAL`; `false` once the client is gone.
pub(super) fn send_all(stream: &UnixStream, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match send(stream.as_fd(), bytes, SendFlags::NOSIGNAL) {
            Ok(0) => return false,
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Sends the first byte of `bytes` with [`PASSED_DESCRIPTORS`] descriptors of `/dev/null` attached,
/// then the rest; the bus closes its own copies when they drop. Returns whether the descriptors went.
pub(super) fn send_with_descriptors(stream: &UnixStream, bytes: &[u8]) -> bool {
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    let Ok(files) = (0..PASSED_DESCRIPTORS)
        .map(|_| File::open("/dev/null"))
        .collect::<Result<Vec<File>, _>>()
    else {
        return false;
    };
    let descriptors: Vec<_> = files.iter().map(AsFd::as_fd).collect();
    let mut space =
        [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(PASSED_DESCRIPTORS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return false;
    }
    // A send interrupted by a signal sent nothing, the descriptors included (`docs/security/fuzzing.md`,
    // "Harness faults", H1): it is made again.
    let sent = loop {
        match sendmsg(
            stream.as_fd(),
            &[IoSlice::new(std::slice::from_ref(first))],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(Errno::INTR) => {}
            outcome => break outcome,
        }
    };
    matches!(sent, Ok(1)) && send_all(stream, rest)
}
