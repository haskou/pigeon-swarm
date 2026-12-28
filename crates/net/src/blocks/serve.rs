// SPDX-License-Identifier: AGPL-3.0-only
//! The serving end of the block protocol (ADR 0009 section 2.9). It hashes
//! nothing and never holds a whole block.

use std::io;

use libp2p::{StreamProtocol, futures::AsyncWriteExt as _};
use pigeon_proto::{
    block_protocol::{AnswerCode, BlockRange, BlockRequest, PROTOCOL_NAME, RequestError},
    object_manifest::{OBJECT_MANIFEST_BYTES, ObjectManifest},
};

use super::{
    ports::{BlockProvider, BlockStream, Refusal, ServedObject},
    reader::read_request,
};

/// The most bytes of a block that a stream holds, as in a forwarded path (ADR
/// 0040). A provider never needs more for one read.
pub const COPY_BYTES: usize = 64 * 1024;

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// The length byte in front of a manifest.
const MANIFEST_LEN: u8 = 42;

const _: () = assert!(MANIFEST_LEN as usize == OBJECT_MANIFEST_BYTES);

/// The bytes of finished blocks that restart the stall timeout (ADR 0009 section
/// 2.8): a peer that asks for tiny blocks cannot hold a place with them.
const PROGRESS_BYTES: u64 = 64 * 1024;

/// Answers the requests of `stream` from `provider`, one after the other, and
/// drops the stream at the end. The next request is read only after the whole
/// answer to the one before.
///
/// It ends without an error when the other end sends no further request, and
/// after a request of an unknown kind, which is answered first.
///
/// # Errors
/// The error of the stream, [`io::ErrorKind::UnexpectedEof`] for a stream that
/// ends inside a request, or the error of a block that could not be read after
/// its code was sent. Nothing more is sent then.
pub async fn serve<S, P>(mut stream: S, provider: &P) -> io::Result<()>
where
    S: BlockStream,
    P: BlockProvider,
{
    let mut kept = Kept::default();
    while let Some(request) = read_request(&mut stream).await? {
        let request = match request {
            Ok(request) => Some(request),
            Err(RequestError::Range(_)) => None,
            Err(RequestError::UnknownKind | RequestError::Length(_)) => {
                send_code(&mut stream, AnswerCode::NotUnderstood).await?;
                return stream.close().await;
            }
        };
        kept.request(&stream);
        match request {
            Some(request) => answer(&mut stream, provider, &request, &mut kept).await?,
            None => send_code(&mut stream, AnswerCode::BadRange).await?,
        }
    }
    Ok(())
}

/// What keeps the place of a stream: its first whole request, then every
/// [`PROGRESS_BYTES`] of finished blocks, over all its answers. Codes, proofs,
/// manifests and later requests do not count.
#[derive(Default)]
struct Kept {
    requested: bool,
    block_bytes: u64,
}

impl Kept {
    fn request<S: BlockStream>(&mut self, stream: &S) {
        if !self.requested {
            self.requested = true;
            stream.progress();
        }
    }

    fn block<S: BlockStream>(&mut self, stream: &S, len: u64) {
        self.block_bytes += len;
        if self.block_bytes >= PROGRESS_BYTES {
            self.block_bytes = 0;
            stream.progress();
        }
    }
}

/// Answers one well formed request. The provider decides before anything of the
/// object is looked at.
async fn answer<S: BlockStream, P: BlockProvider>(
    stream: &mut S,
    provider: &P,
    request: &BlockRequest,
    kept: &mut Kept,
) -> io::Result<()> {
    let mut object = match provider.admit(request).await {
        Ok(object) => object,
        Err(refusal) => return send_code(stream, code_of(refusal)).await,
    };
    match request {
        BlockRequest::Manifest(_) => send_manifest(stream, object.manifest()).await,
        BlockRequest::Range(_, range) => {
            if range.check_against(object.manifest()).is_err() {
                return send_code(stream, AnswerCode::BadRange).await;
            }
            send_range(stream, &mut object, *range, kept).await
        }
    }
}

const fn code_of(refusal: Refusal) -> AnswerCode {
    match refusal {
        Refusal::Busy => AnswerCode::Busy,
        Refusal::Unavailable => AnswerCode::Unavailable,
    }
}

async fn send_code<S: BlockStream>(stream: &mut S, code: AnswerCode) -> io::Result<()> {
    stream.write_all(&[code.as_byte()]).await?;
    stream.flush().await
}

async fn send_manifest<S: BlockStream>(
    stream: &mut S,
    manifest: &ObjectManifest,
) -> io::Result<()> {
    let head = [AnswerCode::Follows.as_byte(), MANIFEST_LEN];
    stream
        .write_all(&[&head[..], &manifest.encode()].concat())
        .await?;
    stream.flush().await
}

/// Sends the blocks of `range` one after the other. A refusal ends the answer in
/// front of a block.
async fn send_range<S: BlockStream, O: ServedObject>(
    stream: &mut S,
    object: &mut O,
    range: BlockRange,
    kept: &mut Kept,
) -> io::Result<()> {
    let mut copy = vec![0; COPY_BYTES];
    for index in range.first()..range.end() {
        let (proof, len) = match admit_block(object, index).await {
            Ok(admitted) => admitted,
            Err(refusal) => return send_code(stream, code_of(refusal)).await,
        };
        stream.write_all(&[AnswerCode::Follows.as_byte()]).await?;
        stream.write_all(&proof).await?;
        copy_block(stream, object, index, len, &mut copy).await?;
        stream.flush().await?;
        kept.block(stream, len);
    }
    Ok(())
}

/// The proof and the length of a stored block, both exactly as the manifest says:
/// a block of any other length is not served.
async fn admit_block<O: ServedObject>(
    object: &mut O,
    index: u64,
) -> Result<(Vec<u8>, u64), Refusal> {
    let len = object.manifest().block_len(index);
    if object.stored_len(index).await? != len {
        return Err(Refusal::Unavailable);
    }
    let proof = object.proof(index).await?;
    if proof.len() != object.manifest().proof_len(index) {
        return Err(Refusal::Unavailable);
    }
    Ok((proof, len))
}

/// Copies the `len` bytes of a block through `copy`. A block that ends early is
/// an error: nothing is filled in.
async fn copy_block<S: BlockStream, O: ServedObject>(
    stream: &mut S,
    object: &mut O,
    index: u64,
    len: u64,
    copy: &mut [u8],
) -> io::Result<()> {
    let mut offset = 0;
    while offset < len {
        let left = usize::try_from(len - offset).unwrap_or(usize::MAX);
        let most = left.min(copy.len());
        let read = object.read(index, offset, &mut copy[..most]).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        stream.write_all(&copy[..read]).await?;
        offset += read as u64;
    }
    Ok(())
}
