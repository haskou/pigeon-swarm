// SPDX-License-Identifier: AGPL-3.0-only
/// Planted uses of the `std` and `tokio` entries.
pub async fn planted() {
    let _ = std::fs::read("x");
    let _ = std::time::Instant::now();
    let _ = std::process::Command::new("x");
    let _ = tokio::time::Instant::now();
    let _ = tokio::fs::read("x").await;
}
