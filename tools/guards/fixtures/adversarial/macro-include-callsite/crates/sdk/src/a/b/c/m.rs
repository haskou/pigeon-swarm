// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: the macro that includes a file.

macro_rules! inc {
    () => {
        include!("../../../x.rs");
    };
}
