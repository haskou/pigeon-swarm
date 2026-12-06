// SPDX-License-Identifier: AGPL-3.0-only
//! 25 sequential `if`s score 26, one above the limit of 25: `clippy::cognitive_complexity` fires once.

/// Sums the flags set in `values`.
#[must_use]
pub fn complex(values: [u32; 25]) -> u32 {
    let mut total = 0_u32;
    if values[0] > 0 {
        total += 1;
    }
    if values[1] > 0 {
        total += 1;
    }
    if values[2] > 0 {
        total += 1;
    }
    if values[3] > 0 {
        total += 1;
    }
    if values[4] > 0 {
        total += 1;
    }
    if values[5] > 0 {
        total += 1;
    }
    if values[6] > 0 {
        total += 1;
    }
    if values[7] > 0 {
        total += 1;
    }
    if values[8] > 0 {
        total += 1;
    }
    if values[9] > 0 {
        total += 1;
    }
    if values[10] > 0 {
        total += 1;
    }
    if values[11] > 0 {
        total += 1;
    }
    if values[12] > 0 {
        total += 1;
    }
    if values[13] > 0 {
        total += 1;
    }
    if values[14] > 0 {
        total += 1;
    }
    if values[15] > 0 {
        total += 1;
    }
    if values[16] > 0 {
        total += 1;
    }
    if values[17] > 0 {
        total += 1;
    }
    if values[18] > 0 {
        total += 1;
    }
    if values[19] > 0 {
        total += 1;
    }
    if values[20] > 0 {
        total += 1;
    }
    if values[21] > 0 {
        total += 1;
    }
    if values[22] > 0 {
        total += 1;
    }
    if values[23] > 0 {
        total += 1;
    }
    if values[24] > 0 {
        total += 1;
    }
    total
}
