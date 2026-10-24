// SPDX-License-Identifier: AGPL-3.0-only
//! The received path of simple lossy WebP (ADR 0017 section 2.4, rules IC2 to
//! IC4).
//!
//! A picture that arrives from the network (a profile avatar or banner, a link
//! preview picture) is accepted in exactly one form: a RIFF container holding
//! one `VP8 ` chunk and nothing else (spec section 3.1). The order is fixed and
//! enforced by the types:
//!
//! 1. [`validate_received`] checks the byte length, the canonical container
//!    (IC4), the VP8 key frame header and the size of the role (IC2). It reads
//!    the bytes only; no decoder exists yet.
//! 2. [`decode_rgb`] takes the [`ValidatedWebp`] that step returned and nothing
//!    else, so a decoder can never be built from bytes that skipped step 1.
//!
//! A picture that fails any step is dropped by the caller and the record that
//! carried it is not (ADR 0017 section 2.4).

mod container;
mod decode;
mod error;
mod frame_header;
mod limits;
mod validate;

pub use decode::{RgbImage, decode_rgb};
pub use error::{DecodeError, ReceivedWebpError};
pub use limits::{DimensionRule, ReceivedLimits, ReceivedRole};
pub use validate::{ValidatedWebp, validate_received};
