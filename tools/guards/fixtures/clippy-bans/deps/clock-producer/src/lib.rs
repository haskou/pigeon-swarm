// SPDX-License-Identifier: AGPL-3.0-only
//! Hands out a std `Instant` without the member that holds it spelling the type.

/// The current `Instant`, as a dependency of the member would return it.
pub fn started() -> std::time::Instant {
    std::time::Instant::now()
}
