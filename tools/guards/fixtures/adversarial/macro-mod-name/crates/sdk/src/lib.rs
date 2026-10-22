// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: `#[path]` before a module named by a metavariable.

macro_rules! declare {
    ($name:ident) => {
        #[path = "../../outside.rs"]
        mod $name;
    };
}

declare!(leaked);
