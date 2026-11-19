// SPDX-License-Identifier: AGPL-3.0-only
//! Eight arguments, one above the limit of seven: `clippy::too_many_arguments` fires once.

/// Adds eight numbers.
#[must_use]
pub fn eight_arguments(
    first: u32,
    second: u32,
    third: u32,
    fourth: u32,
    fifth: u32,
    sixth: u32,
    seventh: u32,
    eighth: u32,
) -> u32 {
    first + second + third + fourth + fifth + sixth + seventh + eighth
}
