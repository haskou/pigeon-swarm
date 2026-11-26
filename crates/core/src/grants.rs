// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the write grants of a device (spec section 3.2.1, rows G1 to
//! G7 and W10; spec section 4.5.5), as pure functions over facts the caller
//! loaded: [`gate`] is the one place of the grant gate.

pub mod gate;
