// SPDX-License-Identifier: AGPL-3.0-only
//! Every function sits on its limit: seven arguments, 100 counted lines (blank and comment lines
//! are not counted), complexity 25 and an exhaustive match under the module-level `deny` of the
//! state-table modules. Nothing here may be reported.
#![deny(clippy::wildcard_enum_match_arm)]

/// Adds seven numbers.
#[must_use]
pub fn seven_arguments(
    first: u32,
    second: u32,
    third: u32,
    fourth: u32,
    fifth: u32,
    sixth: u32,
    seventh: u32,
) -> u32 {
    first + second + third + fourth + fifth + sixth + seventh
}

/// Counts.
#[must_use]
pub fn limit_body() -> u32 {
    let mut total = 0_u32;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;

    // A comment line is not counted.
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total += 1;
    total
}

/// Sums the flags set in `values`.
#[must_use]
pub fn limit_complexity(values: [u32; 24]) -> u32 {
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
    total
}

/// A state with three variants.
#[derive(Clone, Copy)]
pub enum State {
    /// First.
    Open,
    /// Second.
    Closed,
    /// Third.
    Failed,
}

/// Names a state by listing every variant.
#[must_use]
pub fn name(state: State) -> &'static str {
    match state {
        State::Open => "open",
        State::Closed => "closed",
        State::Failed => "failed",
    }
}
