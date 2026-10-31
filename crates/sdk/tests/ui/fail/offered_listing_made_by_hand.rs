// SPDX-License-Identifier: AGPL-3.0-only
//! The witness of linking step A9 cannot be made by hand: its field is private
//! and only step four makes one, after the password-confirmed linking was
//! checked and the reply accepted. The keep exempts the listed key from the
//! own-device notice only for this witness, never for a bare key (ADR 0027
//! section 2.3 and card C2; review SL-PS804 M3).
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_sdk::linking::OfferedListing;

fn probe(key: DeviceAuthPublicKey) -> OfferedListing {
    OfferedListing { key }
}

fn main() {}
