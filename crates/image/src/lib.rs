// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust image codec: WebP, PNG and JPEG decode, WebP and PNG encode.
//!
//! A leaf: it depends on no internal crate, takes every limit as a parameter and does pure
//! computation on bytes (no I/O, no platform `cfg`). Its only internal dependant is `pigeon-core`,
//! which builds and validates the pictures of a `Profile` and of link previews; `node`, `store`,
//! `net`, `crypto`, `proto` and `platform` never reach it, so a node carries no codec (ADR 0017
//! section 2.8; the edge is allowed by ADR 0004 section 3).
//!
//! It holds the received path of simple lossy WebP ([`webp`]): the strict container and size check
//! before any decoder exists (ADR 0017 IC2 to IC4) and the decode of a validated buffer into RGB8.
//! The source path (`png`, `zune-jpeg`, `zenwebp`) is ADR 0017 F2 and F3. Only this crate may
//! depend on a codec crate (ADR 0017 section 4, enforced by `tools/guards`).

#![deny(missing_docs)]

pub mod webp;
