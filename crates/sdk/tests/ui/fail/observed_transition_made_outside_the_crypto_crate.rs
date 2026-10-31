// SPDX-License-Identifier: AGPL-3.0-only
//! An `ObservedTransition` cannot be built by hand: its fields are private and
//! only the observation functions of `pigeon-crypto` make one, so every store
//! writer of the observed set, the notices and the own list that takes one has
//! been through the observation step (ADR 0027 section 2.2, card PS-804). The
//! probe names every field with a value of its type, so it fails only because
//! the fields are private: with public fields it would compile (review
//! SL-PS804 L2; a new public constructor is caught by the public inventory of
//! `pigeon-crypto`, `the_public_surface_equals_the_checked_in_list`).
use pigeon_crypto::identity_records::device_list::observation::{
    anchor::OwnDeviceAnchor, observed_set::ObservedSet, transition::ObservedTransition,
};

fn probe(previous: ObservedSet, observed: ObservedSet, anchor: OwnDeviceAnchor) -> ObservedTransition {
    ObservedTransition {
        previous,
        observed,
        anchor,
        notices: Vec::new(),
        newly_revoked: Vec::new(),
        list_version: 0,
    }
}

fn main() {}
