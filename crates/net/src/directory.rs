// SPDX-License-Identifier: AGPL-3.0-only
//! `/pigeon/directory/0` over `libp2p` (ADR 0014 section 2.1): [`codec`] carries
//! the messages of `pigeon_proto::directory` (the typed requests and responses,
//! the size caps checked before anything is parsed and the canonical-form rule)
//! as one codec for the node side and one for the client side, both on that wire
//! layer. The node side reserves the bytes of a request and of its answer from a
//! [`ByteBudget`](crate::budget::ByteBudget) (ADR 0021 section 2.14).

pub mod codec;

mod held;

#[cfg(test)]
mod tests;
