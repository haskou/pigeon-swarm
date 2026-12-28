// SPDX-License-Identifier: AGPL-3.0-only
//! The frame that opens a hop and the one byte that answers it (ADR 0040 section
//! 2.4). Both ends read a fixed number of bytes and wait for a fixed time.

use std::{fmt, io, time::Duration};

use libp2p::futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use pigeon_proto::member_forwarding::{HOP_FRAME_BYTES, HopCode, HopFrame, HopFrameError};
use tokio::time::timeout;

/// Why no frame came.
#[derive(Debug)]
pub enum HopReadError {
    /// The 40 bytes were not there in time.
    TimedOut,
    /// The stream ended or failed before them.
    Interrupted(io::Error),
    /// The 40 bytes are no frame.
    Refused(HopFrameError),
}

impl fmt::Display for HopReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "the frame of the hop did not come in time",
            Self::Interrupted(_) => "the stream ended before the frame of the hop",
            Self::Refused(_) => "the frame of the hop is refused",
        })
    }
}

impl std::error::Error for HopReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TimedOut => None,
            Self::Interrupted(error) => Some(error),
            Self::Refused(error) => Some(error),
        }
    }
}

/// Reads the 40 bytes that open a hop, and not one more, at most for `within`.
///
/// # Errors
/// [`HopReadError`].
pub async fn read_hop<S: AsyncRead + Unpin>(
    stream: &mut S,
    within: Duration,
) -> Result<HopFrame, HopReadError> {
    let mut bytes = [0; HOP_FRAME_BYTES];
    timeout(within, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| HopReadError::TimedOut)?
        .map_err(HopReadError::Interrupted)?;
    HopFrame::decode(&bytes).map_err(HopReadError::Refused)
}

/// Sends the answer to a frame.
///
/// # Errors
/// The error of the stream.
pub async fn answer_hop<S: AsyncWrite + Unpin>(stream: &mut S, code: HopCode) -> io::Result<()> {
    stream.write_all(&[code.as_byte()]).await?;
    stream.flush().await
}

/// Why a hop has no answer.
#[derive(Debug)]
pub enum HopAskError {
    /// No answer in time.
    TimedOut,
    /// The stream ended or failed before the answer.
    Interrupted(io::Error),
    /// The answer is no code of the protocol.
    UnknownCode(u8),
}

impl fmt::Display for HopAskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "the hop was not answered in time",
            Self::Interrupted(_) => "the stream ended before the answer to the hop",
            Self::UnknownCode(_) => "the answer to the hop is no code",
        })
    }
}

impl std::error::Error for HopAskError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Interrupted(error) => Some(error),
            Self::TimedOut | Self::UnknownCode(_) => None,
        }
    }
}

/// Sends `frame` and reads the one byte of the answer, and not one more, both
/// together at most for `within`.
///
/// # Errors
/// [`HopAskError`].
pub async fn ask_hop<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &HopFrame,
    within: Duration,
) -> Result<HopCode, HopAskError> {
    let exchange = async {
        stream.write_all(&frame.encode()).await?;
        stream.flush().await?;
        let mut answer = [0];
        stream.read_exact(&mut answer).await?;
        Ok(answer[0])
    };
    let byte = timeout(within, exchange)
        .await
        .map_err(|_| HopAskError::TimedOut)?
        .map_err(HopAskError::Interrupted)?;
    HopCode::from_byte(byte).ok_or(HopAskError::UnknownCode(byte))
}

#[cfg(test)]
mod tests;
