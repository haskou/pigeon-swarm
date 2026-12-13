// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the subscribe (ADR 0036 rule 3 item 2): exactly the length the
//! protocol id fixes, never a byte more, within the wait. A stream that ends or
//! resets before all bytes arrived, or does not deliver them within the wait,
//! is closed with no status: every error of [`read_subscribe`] means "close,
//! write nothing".

use std::{future::Future, io, pin::pin};

use libp2p::futures::{
    AsyncRead, AsyncReadExt as _,
    future::{Either, select},
};
use pigeon_proto::mailbox_v1::notify::{NotifyKind, NotifySubscribe};

/// Reads the subscribe of `kind` from `io`. `wait` is the end of the wait of an
/// unauthenticated stream (the challenge validity, ADR 0036 rule 5): a future
/// that completes when it is over, so that the caller's timer is the only clock
/// and a test waits for nothing. Bytes that are all there when the read is
/// polled count as in time.
///
/// # Errors
/// [`io::ErrorKind::UnexpectedEof`] for a stream that ended short,
/// [`io::ErrorKind::TimedOut`] when `wait` completed first, the error of a
/// stream that failed, and [`io::ErrorKind::InvalidData`] for bytes the layout
/// refuses (none do for a full read; kept so no path panics).
pub async fn read_subscribe<T, W>(
    io: &mut T,
    kind: NotifyKind,
    wait: W,
) -> io::Result<NotifySubscribe>
where
    T: AsyncRead + Unpin,
    W: Future<Output = ()>,
{
    let mut bytes = vec![0; kind.subscribe_bytes()];
    match select(pin!(io.read_exact(&mut bytes)), pin!(wait)).await {
        Either::Left((read, _)) => read?,
        Either::Right(((), _)) => return Err(io::ErrorKind::TimedOut.into()),
    }
    NotifySubscribe::decode(kind, &bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
