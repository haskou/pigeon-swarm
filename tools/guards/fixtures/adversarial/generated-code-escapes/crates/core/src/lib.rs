// SPDX-License-Identifier: AGPL-3.0-only
//! Doors the scan cannot place.
macro_rules! parametrised {
    ($file:literal) => {
        include!(concat!(env!("OUT_DIR"), $file));
    };
}
include!(concat!(env!("OUT_DIR"), "/a", ".rs"));
include!(env!("GENERATED_RS"));
include!("/tmp/pigeon-guards-absolute.rs");
