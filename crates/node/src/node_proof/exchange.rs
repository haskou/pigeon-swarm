// SPDX-License-Identifier: AGPL-3.0-only
//! The two ends of one proof exchange on an open stream (ADR 0034 section 2.4).
//! The dialer sends its 9 bytes, half-closes, and reads the listener's answer.
//! The listener reads the dialer's proof, verifies it, and only then sends its
//! own and half-closes; a proof that does not verify gets no byte back. Both
//! check the message against the key of the remote `PeerId` that the security
//! handshake authenticated, never against a key the message carries.

use std::io;

use libp2p::futures::{AsyncRead, AsyncWrite};
use pigeon_crypto::node_pow::{NodeProof, PowDifficulty, ProofRefusal};

use super::codec::{ReadRefusal, judge, read_message, write_message};

/// How an exchange ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The remote proof verified: the connection is node class.
    Verified,
    /// The exchange ended without a valid remote proof.
    Refused(Refusal),
}

/// Why an exchange did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The message was longer than any proof, or the stream failed.
    Read(ReadRefusal),
    /// The message is not a valid proof for the remote key.
    Proof(ProofRefusal),
    /// Writing this node's own proof failed.
    Write(io::ErrorKind),
}

/// The listener's end: reads the dialer's proof from `stream`, and when it
/// verifies at `accepted` for `remote_key`, answers with `own`.
pub async fn answer<S>(
    stream: &mut S,
    remote_key: &[u8; 32],
    accepted: PowDifficulty,
    own: NodeProof,
) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let message = match read_message(stream).await {
        Ok(message) => message,
        Err(refusal) => return Outcome::Refused(Refusal::Read(refusal)),
    };
    if let Err(refusal) = judge(&message, remote_key, accepted) {
        return Outcome::Refused(Refusal::Proof(refusal));
    }
    match write_message(stream, own).await {
        Ok(()) => Outcome::Verified,
        Err(error) => Outcome::Refused(Refusal::Write(error.kind())),
    }
}

/// The dialer's end: sends `own` on `stream`, half-closes, and reads the
/// listener's answer, which must verify at `accepted` for `remote_key`.
pub async fn ask<S>(
    stream: &mut S,
    remote_key: &[u8; 32],
    accepted: PowDifficulty,
    own: NodeProof,
) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(error) = write_message(stream, own).await {
        return Outcome::Refused(Refusal::Write(error.kind()));
    }
    let message = match read_message(stream).await {
        Ok(message) => message,
        Err(refusal) => return Outcome::Refused(Refusal::Read(refusal)),
    };
    match judge(&message, remote_key, accepted) {
        Ok(_) => Outcome::Verified,
        Err(refusal) => Outcome::Refused(Refusal::Proof(refusal)),
    }
}

#[cfg(test)]
mod tests;
