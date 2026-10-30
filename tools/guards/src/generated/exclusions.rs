// SPDX-License-Identifier: AGPL-3.0-only
//! The closed, reviewed list of traits whose impls on a selected type do not
//! become `trait-method` entries (SL-PS771H condition C4, SL-R-PS771 item 3).
//!
//! A `trait-method` entry bans the trait method for every implementor, so it
//! may only name a trait whose methods are a way to get the resource the block
//! bans. The rule for a row:
//!
//! 1. the method works on a value that is already in hand (a view such as
//!    `AsRef` or `AsFd`, a comparison, a copy, a formatter, arithmetic on an
//!    existing `Instant`, a read, write or seek on an open handle or
//!    stream), so the constructors the block bans are what closes it; and
//! 2. banning it for every implementor would also ban code that has nothing
//!    to do with the block: every `Clone`, every integer `Add`, every socket,
//!    pipe and in-memory `Read` or `Write` (`tokio::io` included).
//!
//! A trait that creates, opens, spawns, draws or reads a clock without a handle
//! (`FromRawFd::from_raw_fd`, the platform `OpenOptionsExt`, `CommandExt::exec`)
//! is not on the list and is emitted. Any other trait implemented for a
//! selected type, by any crate of the closure, is emitted too: a new trait enters
//! the list by a reviewed edit of this file with a reason.
//!
//! Rows are the definition paths the pinned nightly prints (`alloc::io::read::Read`:
//! std 1.99 moved the io traits into `core::io` and `alloc::io`, so a row
//! spelled `std::io::Read` matches nothing). A regeneration stops when a row is
//! hit by no block ([`unused_rows`]): a row that names nothing excuses nothing, and
//! the list names exactly the traits the blocks meet.

use std::collections::BTreeSet;

/// One row: `(definition path in the rustdoc JSON, reason)`.
pub type Row = (&'static str, &'static str);

/// `(definition path in the rustdoc JSON, reason)`.
pub const EXCLUDED_TRAITS: &[Row] = &[
    ("core::marker::Send", "marker, no method"),
    ("core::marker::Sync", "marker, no method"),
    ("core::marker::Unpin", "marker, no method"),
    ("core::marker::Freeze", "marker, no method"),
    ("core::marker::Copy", "marker, no method"),
    ("core::marker::StructuralPartialEq", "marker, no method"),
    ("core::panic::unwind_safe::UnwindSafe", "marker, no method"),
    (
        "core::panic::unwind_safe::RefUnwindSafe",
        "marker, no method",
    ),
    ("core::clone::Clone", "copies a value that already exists"),
    ("core::cmp::PartialEq", "comparison of existing values"),
    ("core::cmp::Eq", "comparison of existing values"),
    ("core::cmp::PartialOrd", "comparison of existing values"),
    ("core::cmp::Ord", "comparison of existing values"),
    ("core::hash::Hash", "hashing of an existing value"),
    ("core::fmt::Debug", "formatting of an existing value"),
    ("core::fmt::Display", "formatting of an existing value"),
    (
        "core::default::Default",
        "plain default value; the type entry closes a spelled use",
    ),
    (
        "core::convert::From",
        "a per-type conversion cannot be named; the type entry closes a spelled use",
    ),
    ("core::convert::Into", "blanket over From"),
    (
        "core::convert::TryFrom",
        "a per-type conversion cannot be named; the type entry closes a spelled use",
    ),
    ("core::convert::TryInto", "blanket over TryFrom"),
    ("core::borrow::Borrow", "view of an existing value"),
    ("core::borrow::BorrowMut", "view of an existing value"),
    (
        "alloc::borrow::ToOwned",
        "copies a value that already exists",
    ),
    ("alloc::string::ToString", "formatting of an existing value"),
    ("core::any::Any", "type identity, no resource"),
    (
        "core::iter::traits::iterator::Iterator",
        "needs a value from a constructor the block bans",
    ),
    (
        "core::iter::traits::collect::IntoIterator",
        "needs a value from a constructor the block bans",
    ),
    ("core::error::Error", "describes an error value"),
    (
        "alloc::io::read::Read",
        "reads an open handle or stream, whose constructors the block bans; banned for every implementor it would close every socket and in-memory read",
    ),
    (
        "core::io::write::Write",
        "writes to an open handle or stream, whose constructors the block bans; banned for every implementor it would close every socket and in-memory write",
    ),
    (
        "core::io::seek::Seek",
        "moves in an open handle, whose constructors the block bans",
    ),
    (
        "std::io::stdio::IsTerminal",
        "asks an existing handle, whose constructors the block bans",
    ),
    (
        "tokio::io::async_read::AsyncRead",
        "reads an open handle or stream, whose constructors the block bans",
    ),
    (
        "tokio::io::async_write::AsyncWrite",
        "writes to an open handle or stream, whose constructors the block bans",
    ),
    (
        "tokio::io::async_seek::AsyncSeek",
        "moves in an open handle, whose constructors the block bans",
    ),
    (
        "tokio::io::util::async_read_ext::AsyncReadExt",
        "blanket helpers over AsyncRead, for every reader",
    ),
    (
        "tokio::io::util::async_write_ext::AsyncWriteExt",
        "blanket helpers over AsyncWrite, for every writer",
    ),
    (
        "tokio::io::util::async_seek_ext::AsyncSeekExt",
        "blanket helpers over AsyncSeek, for every seekable",
    ),
    (
        "core::ops::arith::Add",
        "arithmetic on an existing value (an Instant plus a Duration reads no clock)",
    ),
    (
        "core::ops::arith::Sub",
        "arithmetic on an existing value (an Instant minus another reads no clock)",
    ),
    (
        "core::ops::arith::AddAssign",
        "arithmetic on an existing value",
    ),
    (
        "core::ops::arith::SubAssign",
        "arithmetic on an existing value",
    ),
    ("std::os::fd::owned::AsFd", "view of an existing handle"),
    ("std::os::fd::raw::AsRawFd", "view of an existing handle"),
    ("std::os::fd::raw::IntoRawFd", "unwraps an existing handle"),
    (
        "std::os::windows::io::handle::AsHandle",
        "view of an existing handle",
    ),
    (
        "std::os::windows::io::raw::AsRawHandle",
        "view of an existing handle",
    ),
    (
        "std::os::windows::io::raw::IntoRawHandle",
        "unwraps an existing handle",
    ),
];

/// The functions a `returning` or `taking-bound` block matches and no clippy path
/// can name, each reviewed (`Trait::method` for a trait impl that returns the
/// type only through the impl's `Self` or an associated type, a ban on the trait
/// item would reach every implementor; `Owner::method` for a method whose owner
/// has no public path in its document). A hit with no row stops the
/// regeneration, and so does a row no block hits.
pub const INDIRECT_RETURNS: &[Row] = &[
    (
        "core::future::future::Future::poll for async_io::Timer",
        "awaiting an `async_io::Timer` yields the std Instant of the tick (`type Output = Instant`); the trait item returns Poll<Self::Output> for every future, so no path bans one future. The timer is made by `Timer::after`, `at` or `interval`, which return a Timer and not an Instant; keeping it out of product code is the job of the clock port boundary (PS-765), not of this block",
    ),
    (
        "futures_core::stream::Stream::poll_next for async_io::Timer",
        "the Stream impl of an `async_io::Timer` yields the std Instant of each tick through Self::Item; the trait item returns Poll<Option<Self::Item>> for every stream, so no path bans one stream; the timer is made by `Timer::interval`, which the clock port of PS-765 must keep behind its own boundary",
    ),
    (
        "core::borrow::Borrow::borrow for time::instant::Instant",
        "`time::Instant` hands out a reference to the std Instant it already holds: no new clock reading (the wrapper's own `now()` does not return a std Instant, see the hand-back of PS-793)",
    ),
    (
        "core::convert::AsRef::as_ref for time::instant::Instant",
        "`time::Instant` hands out a reference to the std Instant it already holds: no new clock reading",
    ),
    (
        "core::clone::Clone::clone for std::time::Instant",
        "copies an Instant that already exists (a returning block: no new clock reading); the trait item returns Self for every type",
    ),
    (
        "core::convert::From::from for std::time::Instant",
        "converts an Instant that already exists (tokio or time to std); the new reading is banned at its source by the block of `Instant::now`, and the trait item returns Self for every type",
    ),
    (
        "core::ops::arith::Add::add for std::time::Instant",
        "an Instant plus a Duration: derived from an Instant that already exists; the trait item returns Self::Output for every type",
    ),
    (
        "core::ops::arith::Sub::sub for std::time::Instant",
        "an Instant minus a Duration: derived from an Instant that already exists; the trait item returns Self::Output for every type",
    ),
    (
        "proptest::arbitrary::traits::Arbitrary::arbitrary_with for std::time::Instant",
        "proptest is a dev-dependency of crates/crypto and crates/image only: its strategies feed tests and no product code links it",
    ),
    (
        "time::ext::instant::InstantExt::checked_add_signed for std::time::Instant",
        "an Instant moved by a signed Duration: derived from an Instant that already exists",
    ),
    (
        "time::ext::instant::InstantExt::checked_sub_signed for std::time::Instant",
        "an Instant moved by a signed Duration: derived from an Instant that already exists",
    ),
    (
        "core::clone::Clone::clone for tokio::time::instant::Instant",
        "copies an Instant that already exists (a returning block: no new clock reading); the trait item returns Self for every type",
    ),
    (
        "core::convert::From::from for tokio::time::instant::Instant",
        "converts an Instant that already exists (std to tokio); the std instant is banned at its source by its own block, and the trait item returns Self for every type",
    ),
    (
        "core::ops::arith::Add::add for tokio::time::instant::Instant",
        "an Instant plus a Duration: derived from an Instant that already exists; the trait item returns Self::Output for every type",
    ),
    (
        "core::ops::arith::Sub::sub for tokio::time::instant::Instant",
        "an Instant minus a Duration: derived from an Instant that already exists; the trait item returns Self::Output for every type",
    ),
    (
        "futures_core::stream::Stream::poll_next for libp2p_mdns::behaviour::timer::Timer<tokio::time::interval::Interval>",
        "the mDNS tick timer of libp2p yields a tokio Instant through Self::Item; the trait item returns Poll<Option<Self::Item>> for every stream, so no path bans one stream; the interval itself is made by `tokio::time::interval` inside libp2p-mdns, which the clock port of PS-765 must keep behind its own boundary",
    ),
    (
        "libsignal_protocol::handshake::Handshake::initiate for libsignal_protocol::pqxdh::Pqxdh",
        "`Handshake` and `Pqxdh` are `pub(crate)` in libsignal-protocol b2a5c30, so no workspace code can reach `Handshake::initiate`; its public faces are already entries of the block",
    ),
    (
        "libsignal_protocol::kem::DynParameters::encapsulate for generic T",
        "`DynParameters` and `parameters()` are private in libsignal-protocol b2a5c30, so this blanket `encapsulate` over every `Parameters` cannot be called from workspace code; its public faces are already entries of the block",
    ),
    (
        "libsignal_protocol::kem::DynParameters::generate for generic T",
        "`DynParameters` and `parameters()` are private in libsignal-protocol b2a5c30, so this blanket `generate` over every `Parameters` cannot be called from workspace code; its public faces are already entries of the block",
    ),
    (
        "libsignal_protocol::kem::Parameters::encapsulate for libsignal_protocol::kem::kyber1024::Parameters",
        "`Parameters` and `parameters()` are private in libsignal-protocol b2a5c30, so no workspace code can call `encapsulate` on `kyber1024::Parameters`; its public faces are already entries of the block",
    ),
    (
        "libsignal_protocol::kem::Parameters::generate for libsignal_protocol::kem::kyber1024::Parameters",
        "`Parameters` and `parameters()` are private in libsignal-protocol b2a5c30, so no workspace code can call `generate` on `kyber1024::Parameters`; its public faces are already entries of the block",
    ),
];

/// The reason `definition_path` is excluded by `rows`, if it is.
#[must_use]
pub fn exclusion_reason(rows: &[Row], definition_path: &str) -> Option<&'static str> {
    rows.iter()
        .find(|(path, _)| *path == definition_path)
        .map(|(_, reason)| *reason)
}

/// The paths of `rows` that no block hit (`hit` holds the definition paths the
/// blocks reported as excluded), sorted.
#[must_use]
pub fn unused_rows(rows: &[Row], hit: &BTreeSet<String>) -> Vec<&'static str> {
    let mut unused: Vec<&'static str> = rows
        .iter()
        .map(|(path, _)| *path)
        .filter(|path| !hit.contains(*path))
        .collect();
    unused.sort_unstable();
    unused
}
