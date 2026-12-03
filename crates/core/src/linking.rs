// SPDX-License-Identifier: AGPL-3.0-only
//! The strict readers of device linking (ADR 0025): the provisioning payload the new device reads
//! (`payload`, section 2.8.2) and the reply the existing device reads (`reply`, section 2.8.4).
//!
//! Both read decrypted bytes that another device wrote, check them against one encoding and hand
//! out what they hold. They write nothing and build no seed: the writers and the one parse of the
//! provisioned seed are in `pigeon-sdk`.

pub mod payload;
pub mod reply;

#[cfg(test)]
mod test_records;
