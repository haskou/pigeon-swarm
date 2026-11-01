// SPDX-License-Identifier: AGPL-3.0-only
//! The audit gate of the key adapter copied into another module: only `keys` may carry it.
#![cfg_attr(
    not(pigeon_keys_audit),
    allow( //~ SUPPRESSION R3
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "a copy of the gate"
    )
)]
