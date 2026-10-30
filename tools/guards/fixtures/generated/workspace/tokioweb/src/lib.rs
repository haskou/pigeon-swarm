// SPDX-License-Identifier: AGPL-3.0-only
/// Planted use of the `std` entry that exists on the web triple too.
pub async fn planted() {
    let _ = std::time::Instant::now();
    tokio::task::yield_now().await;
}
