// SPDX-License-Identifier: AGPL-3.0-only
//! Implements the trait through the rename made in `alias_source.rs`. Nothing
//! here is reported, because the rename is: the guard does not follow aliases
//! across files, it makes them impossible.

impl crate::alias_source::Random for Hidden {}
