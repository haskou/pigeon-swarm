// SPDX-License-Identifier: AGPL-3.0-only
//! Validation and protobuf mapping of the `/pigeon/mailbox/1` responses.
//!
//! Overall size cap, then the checks that read the bytes without protobuf (the
//! one-body check and the entry count of a blob response, [`super::response_entries`]),
//! then protobuf and fields, the cap of the variant and the canonical
//! re-encode check.

use prost::Message as _;

use super::response_entries::check_before_protobuf;
use super::{
    IntroBlobName, IntroTicket, LinkingBundleBytes, MailboxField, MailboxV1Error, Response,
    check_blobs, check_len, check_named_blobs, decode_canonical, exact,
    limits::{
        MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_READ_INTRO_RESPONSE_BYTES, MAX_RESPONSE_BYTES,
        MAX_SMALL_RESPONSE_BYTES,
    },
    wire::{self, ErrorCode},
};
use crate::challenge::ChallengeNonce;

impl Response {
    /// Checks the content limits the types do not carry: blob count and size,
    /// one name per intro blob, and that an error code is a real one.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn validate(&self) -> Result<(), MailboxV1Error> {
        match self {
            Self::Get { blobs } => check_blobs(blobs),
            Self::ReadIntro { blobs, names } => check_named_blobs(blobs, names),
            Self::Error(ErrorCode::Unspecified) => Err(MailboxV1Error::UnknownErrorCode(
                ErrorCode::Unspecified as i32,
            )),
            Self::Put
            | Self::Register
            | Self::PutIntro
            | Self::PublishLinkingBundle
            | Self::FetchLinkingBundle { .. }
            | Self::CloseLinking
            | Self::ConfirmLinkingIntro
            | Self::ConfirmMailbox
            | Self::ConfirmIntro
            | Self::Challenge { .. }
            | Self::ReserveIntro { .. }
            | Self::TimestampRefused { .. }
            | Self::Error(_) => Ok(()),
        }
    }

    /// The largest encoding this variant can have. Only the two blob-carrying
    /// variants may approach [`MAX_RESPONSE_BYTES`].
    const fn max_encoded_bytes(&self) -> usize {
        match self {
            Self::Get { .. } => MAX_RESPONSE_BYTES,
            Self::ReadIntro { .. } => MAX_READ_INTRO_RESPONSE_BYTES,
            Self::FetchLinkingBundle { .. } => MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
            Self::Put
            | Self::Register
            | Self::PutIntro
            | Self::PublishLinkingBundle
            | Self::CloseLinking
            | Self::ConfirmLinkingIntro
            | Self::ConfirmMailbox
            | Self::ConfirmIntro
            | Self::Challenge { .. }
            | Self::ReserveIntro { .. }
            | Self::TimestampRefused { .. }
            | Self::Error(_) => MAX_SMALL_RESPONSE_BYTES,
        }
    }

    /// Encodes after validating.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn encode(&self) -> Result<Vec<u8>, MailboxV1Error> {
        use wire::mailbox_response::Body;
        self.validate()?;
        let body = match self {
            Self::Put => Body::Put(wire::PutResponse {}),
            Self::Register => Body::Register(wire::RegisterResponse {}),
            Self::PutIntro => Body::PutIntro(wire::PutIntroResponse {}),
            Self::PublishLinkingBundle => {
                Body::PublishLinkingBundle(wire::PublishLinkingBundleResponse {})
            }
            Self::CloseLinking => Body::CloseLinking(wire::CloseLinkingResponse {}),
            Self::ConfirmLinkingIntro => {
                Body::ConfirmLinkingIntro(wire::ConfirmLinkingIntroResponse {})
            }
            Self::ConfirmMailbox => Body::ConfirmMailbox(wire::ConfirmMailboxResponse {}),
            Self::ConfirmIntro => Body::ConfirmIntro(wire::ConfirmIntroResponse {}),
            Self::FetchLinkingBundle { bundle } => {
                Body::FetchLinkingBundle(wire::FetchLinkingBundleResponse {
                    bundle: bundle.as_bytes().to_vec(),
                })
            }
            Self::Get { blobs } => Body::Get(wire::GetResponse {
                blobs: blobs.clone(),
            }),
            Self::ReadIntro { blobs, names } => Body::ReadIntro(wire::ReadIntroResponse {
                blobs: blobs.clone(),
                names: names.iter().map(|name| name.as_bytes().to_vec()).collect(),
            }),
            Self::Challenge { nonce } => Body::Challenge(wire::ChallengeResponse {
                nonce: nonce.as_bytes().to_vec(),
            }),
            Self::ReserveIntro { ticket } => Body::ReserveIntro(wire::ReserveIntroResponse {
                ticket: ticket.as_bytes().to_vec(),
            }),
            Self::TimestampRefused { node_time_ms } => {
                Body::TimestampRefused(wire::TimestampRefusedResponse {
                    node_time_ms: *node_time_ms,
                })
            }
            Self::Error(code) => Body::Error(wire::ErrorResponse { code: *code as i32 }),
        };
        Ok(wire::MailboxResponse { body: Some(body) }.encode_to_vec())
    }

    /// Decodes untrusted bytes: size first, then the body must be the one
    /// field of the envelope and a blob response may hold at most
    /// `MAX_GET_BLOBS` blobs and as many names (both read from the bytes,
    /// before protobuf allocates anything), then protobuf and fields, the
    /// variant's cap and the canonical re-encode check.
    ///
    /// # Errors
    /// The first violated limit or rule. Before protobuf runs, a body cut
    /// short or a first byte that is no field tag is
    /// [`MailboxV1Error::Malformed`], bytes after the body (a second body of
    /// any kind) or a padded length are [`MailboxV1Error::NotCanonical`], and
    /// the entries of a `Get` or `ReadIntro` body are
    /// [`MailboxV1Error::TooManyBlobs`], [`MailboxV1Error::TooManyNames`] or
    /// [`MailboxV1Error::NotCanonical`] (another field, another wire type).
    pub fn decode(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        let max = linking_cap_by_first_tag(bytes).unwrap_or(MAX_RESPONSE_BYTES);
        check_len(bytes, max)?;
        check_before_protobuf(bytes)?;
        decode_canonical(bytes, max, Self::parse, Self::encode)
    }

    fn parse(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        use wire::mailbox_response::Body;
        let envelope =
            wire::MailboxResponse::decode(bytes).map_err(|_| MailboxV1Error::Malformed)?;
        let response = match envelope.body.ok_or(MailboxV1Error::MissingBody)? {
            Body::Put(_) => Self::Put,
            Body::Register(_) => Self::Register,
            Body::PutIntro(_) => Self::PutIntro,
            Body::PublishLinkingBundle(_) => Self::PublishLinkingBundle,
            Body::CloseLinking(_) => Self::CloseLinking,
            Body::ConfirmLinkingIntro(_) => Self::ConfirmLinkingIntro,
            Body::ConfirmMailbox(_) => Self::ConfirmMailbox,
            Body::ConfirmIntro(_) => Self::ConfirmIntro,
            Body::FetchLinkingBundle(fetch) => Self::FetchLinkingBundle {
                bundle: LinkingBundleBytes::from_wire(&fetch.bundle)?,
            },
            Body::Get(get) => Self::Get { blobs: get.blobs },
            Body::ReadIntro(read) => Self::ReadIntro {
                names: read
                    .names
                    .iter()
                    .map(|name| IntroBlobName::from_wire(name))
                    .collect::<Result<_, _>>()?,
                blobs: read.blobs,
            },
            Body::Challenge(challenge) => Self::Challenge {
                nonce: ChallengeNonce::new(exact(&challenge.nonce, MailboxField::ChallengeNonce)?),
            },
            Body::ReserveIntro(reserve) => Self::ReserveIntro {
                ticket: IntroTicket::from_wire(&reserve.ticket)?,
            },
            Body::TimestampRefused(refused) => Self::TimestampRefused {
                node_time_ms: refused.node_time_ms,
            },
            Body::Error(error) => Self::Error(
                ErrorCode::try_from(error.code)
                    .map_err(|_| MailboxV1Error::UnknownErrorCode(error.code))?,
            ),
        };
        check_len(bytes, response.max_encoded_bytes())?;
        response.validate()?;
        Ok(response)
    }
}

/// As the request side: a fetch response is the envelope field 11 (wire type
/// 2), known from the first byte, so a response above 1 905 bytes that claims
/// to be one is refused before protobuf reads a field.
const fn linking_cap_by_first_tag(bytes: &[u8]) -> Option<usize> {
    const FETCH_TAG: u8 = (11 << 3) | 2;
    match bytes.first() {
        Some(&FETCH_TAG) => Some(MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES),
        _ => None,
    }
}
