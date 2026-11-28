// SPDX-License-Identifier: AGPL-3.0-only
//! Test code by its own inner attribute: an `OUT_DIR` include here is not product code.
#![cfg(test)]
include!(concat!(env!("OUT_DIR"), "/also_test_only.rs"));
