// SPDX-License-Identifier: AGPL-3.0-only
//! The one reader and the one writer of `/pigeon/node-proof/1` (ADR 0034
//! sections 2.2 and 2.4). The reader takes at most [`READ_CAP`] bytes into a
//! fixed array, so nothing grows with the input, and stops at the end of the
//! stream or at the cap; the writer writes the 9 bytes and half-closes. The
//! verdict is [`judge`], which is `pigeon_crypto::node_pow::verify_node_proof`
//! for the key of the authenticated remote `PeerId`: the length and the version
//! are refused before any key work and any hash.

use std::io;

use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
};
use pigeon_crypto::node_pow::{
    NodeProof, PROOF_LEN, PowDifficulty, ProofRefusal, verify_node_proof,
};

/// The id of the protocol of the exchange (ADR 0034 section 2.4).
pub const PROTOCOL_ID: &str = "/pigeon/node-proof/1";

/// The protocol of the exchange, as a `libp2p` type.
pub const PROTOCOL: StreamProtocol = StreamProtocol::new(PROTOCOL_ID);

/// The longest known proof plus one byte, so that a longer message is seen
/// (ADR 0034 section 2.4 item 1).
pub const READ_CAP: usize = PROOF_LEN + 1;

/// What the reader took: at most [`PROOF_LEN`] bytes, then the end of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    bytes: [u8; READ_CAP],
    len: usize,
}

impl Message {
    /// The bytes that arrived before the end of the stream.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Why the reader stopped without a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadRefusal {
    /// [`READ_CAP`] bytes arrived: the message is longer than any proof.
    TooLong,
    /// The stream failed before its end.
    Io(io::ErrorKind),
}

/// Reads one message: up to the end of the stream, or [`READ_CAP`] bytes.
///
/// # Errors
/// [`ReadRefusal::TooLong`] when [`READ_CAP`] bytes arrive, [`ReadRefusal::Io`]
/// when the stream fails first.
pub async fn read_message<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Message, ReadRefusal> {
    let mut bytes = [0_u8; READ_CAP];
    let mut len = 0;
    while len < READ_CAP {
        match stream.read(&mut bytes[len..]).await {
            Ok(0) => return Ok(Message { bytes, len }),
            Ok(read) => len += read,
            Err(error) => return Err(ReadRefusal::Io(error.kind())),
        }
    }
    Err(ReadRefusal::TooLong)
}

/// Writes `proof` and half-closes the stream, so the other side sees the end of
/// the message and the stream cannot be held open (ADR 0034 section 2.4).
///
/// # Errors
/// The stream failed.
pub async fn write_message<W: AsyncWrite + Unpin>(
    stream: &mut W,
    proof: NodeProof,
) -> io::Result<()> {
    stream.write_all(&proof.to_bytes()).await?;
    stream.close().await
}

/// The verdict on `message` for `remote_key`, the key of the authenticated
/// remote `PeerId`, at the difficulty `accepted`.
///
/// # Errors
/// The refusal of `verify_node_proof`.
pub fn judge(
    message: &Message,
    remote_key: &[u8; 32],
    accepted: PowDifficulty,
) -> Result<NodeProof, ProofRefusal> {
    verify_node_proof(remote_key, message.as_slice(), accepted)
}

#[cfg(test)]
mod tests;
