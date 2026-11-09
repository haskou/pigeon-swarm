// SPDX-License-Identifier: AGPL-3.0-only
//! An `ObservedOwnList` cannot be built with a struct expression: only the
//! observation exit of a served list makes one, after the step ran (ADR 0027
//! section 2.2; holder SL-HOLD-PS1114, D2, T10).
use pigeon_sdk::directory::ObservedOwnList;

fn probe() -> ObservedOwnList {
    ObservedOwnList {
        bytes: Vec::new(),
    }
}

fn main() {}
