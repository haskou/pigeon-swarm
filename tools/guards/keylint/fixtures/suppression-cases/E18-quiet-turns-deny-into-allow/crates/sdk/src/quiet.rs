// SPDX-License-Identifier: AGPL-3.0-only
//! PS-214: a macro that takes `deny(lint) item` and emits `allow(lint) item`.

macro_rules! quiet {
    (deny($lint:meta) $item:item) => {
        #[allow($lint)]
        $item
    };
}

quiet!(deny(clippy::disallowed_methods) pub fn loud() -> u32 { 1 }); //~ SUPPRESSION R5
