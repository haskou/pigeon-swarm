// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate.

macro_rules! quiet {
    ($lint:meta, $item:item) => {
        #[allow($lint)]
        $item
    };
}

quiet!(clippy::disallowed_types, pub struct Hidden;);
