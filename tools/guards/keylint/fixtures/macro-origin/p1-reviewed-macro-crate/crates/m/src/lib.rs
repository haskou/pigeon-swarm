// SPDX-License-Identifier: AGPL-3.0-only
//! P1: a reviewed procedural macro.
/// A trait with an async method.
#[async_trait::async_trait]
pub trait Fetch {
    /// Returns a number.
    async fn fetch(&self) -> u8;
}
