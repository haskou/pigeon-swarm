// SPDX-License-Identifier: AGPL-3.0-only
/// The banned call, no gate.
pub fn hidden() -> &'static str {
    std::process::abort()
}
