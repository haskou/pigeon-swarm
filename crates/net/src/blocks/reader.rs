// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the block protocol, each of exactly the bytes that the protocol
//! fixes (ADR 0009 section 2.9). They have no clock: [`serve`](super::serve)
//! runs under the stall timeout of its stream, and [`ask`](super::ask) adds the
//! timeouts of an answer.

use std::{fmt, io};

use libp2p::futures::{AsyncRead, AsyncReadExt as _};
use pigeon_proto::{
    block_protocol::{
        BlockRange, BlockRequest, RANGE_REQUEST_BYTES, RangeError, RequestError, RequestKind,
    },
    object_manifest::{MAX_OBJECT_MANIFEST_READ_BYTES, OBJECT_HASH_BYTES},
};

use super::{
    error::{AnswerFault, AskError, follows},
    ports::BlockVerifier,
};

/// Reads one request: its kind, then exactly the bytes of that kind, and none
/// after an unknown kind. `None` is the end of the stream between two requests.
///
/// # Errors
/// [`io::ErrorKind::UnexpectedEof`] for a stream that ends inside a request, or
/// the error of the stream.
pub async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<Option<Result<BlockRequest, RequestError>>> {
    let Some(kind) = read_byte(stream).await? else {
        return Ok(None);
    };
    let len = RequestKind::from_byte(kind).map_or(1, RequestKind::request_len);
    let mut request = [0; RANGE_REQUEST_BYTES];
    request[0] = kind;
    stream.read_exact(&mut request[1..len]).await?;
    Ok(Some(BlockRequest::decode(&request[..len])))
}

/// Reads the code in front of an answer. `Ok` means that a manifest or a block
/// follows.
///
/// # Errors
/// [`AskError::Busy`] also for a stream that ended without a byte, the outcome
/// of any other code, or [`AskError::Interrupted`].
pub async fn read_answer_code<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), AskError> {
    let code = read_byte(stream).await.map_err(AskError::Interrupted)?;
    follows(code.ok_or(AskError::Busy { ended: true })?)
}

/// Reads the manifest after its code: a length of 1 to 64, then that many bytes.
/// They are not checked against the object root.
///
/// # Errors
/// [`AnswerFault::ManifestLength`] before any byte of the manifest is read, or
/// [`AskError::Interrupted`].
pub async fn read_manifest<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, AskError> {
    let [len] = read_array(stream).await?;
    if !(1..=MAX_OBJECT_MANIFEST_READ_BYTES).contains(&usize::from(len)) {
        return Err(AskError::Fault(AnswerFault::ManifestLength(len)));
    }
    read_vec(stream, usize::from(len)).await
}

/// A block that passed the check of its verifier. Made in one place, after that
/// check.
pub struct ReceivedBlock {
    index: u64,
    is_last: bool,
    bytes: Vec<u8>,
    leaf_hash: [u8; OBJECT_HASH_BYTES],
}

impl ReceivedBlock {
    /// The number of the block in its object, from 0.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Whether this is the last block of the object.
    #[must_use]
    pub const fn is_last(&self) -> bool {
        self.is_last
    }

    /// The checked ciphertext.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The hash of the block in the tree, from the verifier.
    #[must_use]
    pub const fn leaf_hash(&self) -> &[u8; OBJECT_HASH_BYTES] {
        &self.leaf_hash
    }

    /// The checked ciphertext, without a copy.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Shows the place and the length of the block, not its bytes.
impl fmt::Debug for ReceivedBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedBlock")
            .field("index", &self.index)
            .field("is_last", &self.is_last)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Where the reader stands in an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Position {
    /// In front of the code of the next block.
    Code,
    /// After a code that says that the block follows.
    Block,
    /// Unknown: a read failed, or its future was dropped before its end.
    Lost,
}

/// Reads the blocks of one range and checks each at its arrival.
///
/// The index, the lengths and the end of the object come from the manifest of
/// the verifier, never from the stream. After an error, or a read that was
/// dropped before its end, every later read is an error and reads nothing.
pub struct RangeReader<'a, S, V: BlockVerifier> {
    pub(super) stream: S,
    verifier: &'a V,
    check: V::Range,
    range: BlockRange,
    next: u64,
    position: Position,
}

impl<'a, S: AsyncRead + Unpin, V: BlockVerifier> RangeReader<'a, S, V> {
    /// The reader of the answer to `range`. It reads nothing yet.
    ///
    /// # Errors
    /// [`RangeError`] when the object of `verifier` has no such range.
    pub fn new(stream: S, range: BlockRange, verifier: &'a V) -> Result<Self, RangeError> {
        range.check_against(verifier.manifest())?;
        let check = verifier.range(range.first(), range.count().into());
        Ok(Self {
            stream,
            verifier,
            check: check.ok_or(RangeError::PastObject)?,
            range,
            next: range.first(),
            position: Position::Code,
        })
    }

    /// Reads the code of the next block, unless it was read before.
    ///
    /// # Errors
    /// [`AskError`]. A stream that ends is busy only in front of the first block;
    /// later the answer broke off.
    pub(super) async fn read_code(&mut self) -> Result<(), AskError> {
        match self.position {
            Position::Block => return Ok(()),
            Position::Lost => {
                let over = io::Error::other("the answer ended with an error before");
                return Err(AskError::Interrupted(over));
            }
            Position::Code => {}
        }
        self.position = Position::Lost;
        if self.next == self.range.first() {
            read_answer_code(&mut self.stream).await?;
        } else {
            let [code] = read_array(&mut self.stream).await?;
            follows(code)?;
        }
        self.position = Position::Block;
        Ok(())
    }

    /// The next block of the range, checked, or `None` after the last one. It
    /// reads exactly the bytes of this block and none after it.
    ///
    /// # Errors
    /// [`AskError`].
    pub async fn next(&mut self) -> Result<Option<ReceivedBlock>, AskError> {
        if self.next == self.range.end() {
            return Ok(None);
        }
        self.read_code().await?;
        self.position = Position::Lost;
        let index = self.next;
        let manifest = self.verifier.manifest();
        let block_len = usize::try_from(manifest.block_len(index))
            .map_err(|_| AskError::Range(RangeError::TooManyBytes))?;
        let proof = read_vec(&mut self.stream, manifest.proof_len(index)).await?;
        let bytes = read_vec(&mut self.stream, block_len).await?;
        let leaf_hash = self
            .verifier
            .accept(&mut self.check, &proof, &bytes)
            .ok_or(AskError::Fault(AnswerFault::WrongBlock(index)))?;
        self.next = index + 1;
        self.position = Position::Code;
        Ok(Some(ReceivedBlock {
            index,
            is_last: self.next == manifest.block_count(),
            bytes,
            leaf_hash,
        }))
    }
}

/// One byte, or `None` at the end of the stream.
async fn read_byte<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<u8>> {
    let mut byte = [0; 1];
    let read = stream.read(&mut byte).await?;
    Ok((read > 0).then_some(byte[0]))
}

async fn read_array<S: AsyncRead + Unpin, const N: usize>(
    stream: &mut S,
) -> Result<[u8; N], AskError> {
    let mut bytes = [0; N];
    let read = stream.read_exact(&mut bytes).await;
    read.map_err(AskError::Interrupted)?;
    Ok(bytes)
}

async fn read_vec<S: AsyncRead + Unpin>(stream: &mut S, len: usize) -> Result<Vec<u8>, AskError> {
    let mut bytes = vec![0; len];
    let read = stream.read_exact(&mut bytes).await;
    read.map_err(AskError::Interrupted)?;
    Ok(bytes)
}
