// SPDX-License-Identifier: AGPL-3.0-only
//! The block protocol over a stream (ADR 0009 section 2.9). The bytes, the codes
//! and the caps are in `pigeon_proto::block_protocol`.
//! - [`serve`] answers the requests of one stream, one after the other. What it
//!   serves is behind [`BlockProvider`] and [`ServedObject`].
//! - [`ask_manifest`] and [`ask_range`] ask on a stream. Each block goes through
//!   the [`BlockVerifier`] at its arrival, before it is handed out as a
//!   [`ReceivedBlock`] and before the next one is read.
//! - [`read_request`], [`read_answer_code`], [`read_manifest`] and
//!   [`RangeReader`] are the reads below both ends, without a clock.
//! - [`AnswerTimeouts`] holds how long an answer may take.
//! - [`download`] asks several nodes at once for the ranges of one object, inside
//!   [`DownloadLimits`]. Its nodes and its blocks are behind [`BlockSource`] and
//!   [`BlockSink`].
//!
//! This crate computes no hash: the verifier of a program is the one of
//! `pigeon-crypto`.

mod ask;
mod download;
mod error;
mod limits;
mod ports;
mod reader;
mod schedule;
mod serve;
#[cfg(test)]
mod tests;
mod timeouts;

pub use ask::{RangeAnswer, ask_manifest, ask_range};
pub use download::{DownloadError, download};
pub use error::{AnswerFault, AskError};
pub use limits::{DownloadLimits, DownloadLimitsError, DownloadSettings};
pub use ports::{
    BlockProvider, BlockSink, BlockSource, BlockStream, BlockVerifier, Refusal, ServedObject,
};
pub use reader::{RangeReader, ReceivedBlock, read_answer_code, read_manifest, read_request};
pub use schedule::WantedError;
pub use serve::{COPY_BYTES, protocol, serve};
pub use timeouts::{AnswerTimeouts, AnswerTimeoutsError};
