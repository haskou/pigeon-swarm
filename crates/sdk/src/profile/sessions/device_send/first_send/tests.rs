// SPDX-License-Identifier: AGPL-3.0-only
//! The proof that `ListsFetched::record` takes is the `SpentListFetch` of a
//! spent `VerifiedListFetch`. The compile-fail case
//! `verified_list_fetch_made_by_hand` holds the outside-crate half of the
//! proof; these assertions hold the in-crate type that the record really takes:
//! a derive on it would let an address be recorded with no fetch behind it (ADR
//! 0002 R7, receive side).

use super::SpentListFetch;
use crate::test_type_probes::assert_not_impl;

assert_not_impl!(SpentListFetch, Clone);
assert_not_impl!(SpentListFetch, Copy);
assert_not_impl!(SpentListFetch, Default);
assert_not_impl!(SpentListFetch, std::fmt::Debug);
assert_not_impl!(SpentListFetch, std::fmt::Display);
assert_not_impl!(SpentListFetch, serde::Serialize);
