// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the serving side: who pays for what and when it ends, on a clock that only
//! the tests move; what a lookup says about an object of the real store; and how many reads run
//! at once.
//!
//! The day of these tests is 1 GiB, 16 384 blocks of 64 KiB. A share is an eighth of it, 2 048
//! blocks.

mod budget;
mod disk;
mod floods;
mod stored;
mod support;
