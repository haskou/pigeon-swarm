// SPDX-License-Identifier: AGPL-3.0-only
//! SL-T3, crate half for the state machine (holder PS-779, properties I5 and
//! I6): the holders of the machine carry the secrets of the linking only as
//! their type parameters, by value, and copy or print nothing.
//!
//! `pigeon-sdk` instantiates the machine with its own secret holders: the
//! accepted provisioning `P` (the seed, the grants, the temporary session),
//! the draft `D` (the profile, the root key, the device key, the mailbox keys)
//! and the registered grants `G`. Their wipe is bound in `pigeon-sdk` (the
//! receive test of the wiped holders, the erase tests of the draft and the
//! handover test). The first test binds the shape: an exhaustive destructure
//! by value of every holder, each field at its exact type, so a new field (a
//! seed, key, grant or session type beside the parameters), a new variant or
//! a changed field type fails to build here. The second test binds the
//! traits: every holder is probed at a stand-in that itself copies and
//! prints, so a derive (which holds when the parameters do) or an
//! implementation with no bound on them fails to build here. Either failure
//! goes back to the security-lead.

use std::{fmt, sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::Clock, device::DeviceId, device_auth::DeviceAuthPublicKey, identity::IdentityPublicKey,
    identity_records::device_list::VerifiedDeviceList, local_protection::MonotonicClock, mothers,
};

use super::{
    Held, Linked, Machine, RegisterOutcome, Stage, WaitEnd, WaitStep, Waiting, WipeReason,
};
use crate::{cancel::CancelHandle, rotation::NodeRotation};

/// The stand-in for a secret a holder carries: it implements no trait.
struct Secret;

/// A stand-in that copies and prints: a holder derived over it copies or
/// prints too, so the probes see a derive.
#[derive(Clone, Debug)]
struct Printable;

impl fmt::Display for Printable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("printable")
    }
}

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`, as in
/// `pigeon_crypto::creation`).
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

/// `assert_not_impl!` of `Clone`, `Debug` and `Display` for each type.
macro_rules! assert_no_copy_or_print {
    ($($type:ty),+ $(,)?) => {$(
        assert_not_impl!($type, Clone);
        assert_not_impl!($type, fmt::Debug);
        assert_not_impl!($type, fmt::Display);
    )+};
}

/// Every field of a held acceptance, in declaration order.
type HeldParts = (
    IdentityPublicKey,
    Secret,
    Duration,
    bool,
    Option<Secret>,
    Option<Vec<u8>>,
);

/// Every field of a waiting device, in declaration order.
type WaitingParts = (
    Duration,
    Secret,
    Secret,
    DeviceAuthPublicKey,
    VerifiedDeviceList,
    Vec<u8>,
    NodeRotation,
);

/// Every field of a linked device, in declaration order.
type LinkedParts = (DeviceId, VerifiedDeviceList, Vec<u8>, Secret, Secret);

/// Every field of the machine, in declaration order.
type MachineParts = (
    Arc<dyn Clock>,
    Arc<dyn MonotonicClock>,
    CancelHandle,
    Secret,
    Stage<Secret, Secret, Secret, Secret>,
);

/// What each stage holds: the invitation and its rounds, the held acceptance
/// or the waiting device; nothing once over.
type StageParts = (
    Option<(Secret, Secret)>,
    Option<Held<Secret, Secret>>,
    Option<Waiting<Secret, Secret>>,
);

fn parts_of_held(held: Held<Secret, Secret>) -> HeldParts {
    let Held {
        temporary_identity_key,
        provisioning,
        accepted_at,
        confirmed,
        draft,
        unsent,
    } = held;
    (
        temporary_identity_key,
        provisioning,
        accepted_at,
        confirmed,
        draft,
        unsent,
    )
}

fn parts_of_waiting(waiting: Waiting<Secret, Secret>) -> WaitingParts {
    let Waiting {
        accepted_at,
        provisioning,
        draft,
        device_key,
        known,
        known_bytes,
        rotation,
    } = waiting;
    (
        accepted_at,
        provisioning,
        draft,
        device_key,
        known,
        known_bytes,
        rotation,
    )
}

fn parts_of_linked(linked: Linked<Secret, Secret>) -> LinkedParts {
    let Linked {
        device_id,
        device_list,
        device_list_bytes,
        provisioning,
        draft,
    } = linked;
    (
        device_id,
        device_list,
        device_list_bytes,
        provisioning,
        draft,
    )
}

fn parts_of_machine(machine: Machine<Secret, Secret, Secret, Secret, Secret>) -> MachineParts {
    let Machine {
        clock,
        monotonic,
        cancel,
        port,
        stage,
    } = machine;
    (clock, monotonic, cancel, port, stage)
}

fn parts_of_stage(stage: Stage<Secret, Secret, Secret, Secret>) -> StageParts {
    match stage {
        Stage::Inviting { invitation, rounds } => (Some((invitation, rounds)), None, None),
        Stage::Accepted(held) => (None, Some(*held), None),
        Stage::Waiting(waiting) => (None, None, Some(*waiting)),
        Stage::Over => (None, None, None),
    }
}

fn held_by_end(end: WaitEnd<Secret, Secret>) -> Result<Linked<Secret, Secret>, WipeReason> {
    match end {
        WaitEnd::Linked(linked) => Ok(*linked),
        WaitEnd::Wiped(reason) => Err(reason),
    }
}

fn held_by_step(step: WaitStep<Secret, Secret>) -> Option<WaitEnd<Secret, Secret>> {
    match step {
        WaitStep::Waiting => None,
        WaitStep::Ended(end) => Some(end),
    }
}

fn held_by_registration(outcome: RegisterOutcome<Secret>) -> Result<Secret, WipeReason> {
    match outcome {
        RegisterOutcome::Registered(grants) => Ok(grants),
        RegisterOutcome::CutOff(reason) => Err(reason),
    }
}

/// A held acceptance of the stand-ins, for the temporary identity `key`.
fn held(key: IdentityPublicKey) -> Held<Secret, Secret> {
    Held {
        temporary_identity_key: key,
        provisioning: Secret,
        accepted_at: Duration::from_secs(1),
        confirmed: true,
        draft: Some(Secret),
        unsent: Some(b"sealed reply".to_vec()),
    }
}

#[test]
fn the_holders_of_the_machine_carry_a_secret_only_as_their_parameters() {
    let key = *mothers::account_keys_a()
        .expect("the keys of test account A")
        .identity_public_key();

    let (identity, Secret, accepted_at, confirmed, draft, unsent) = parts_of_held(held(key));
    assert_eq!(identity, key);
    assert_eq!(accepted_at, Duration::from_secs(1));
    assert!(confirmed);
    assert!(matches!(draft, Some(Secret)));
    assert_eq!(unsent.as_deref(), Some(b"sealed reply".as_slice()));

    assert!(matches!(
        parts_of_stage(Stage::Inviting {
            invitation: Secret,
            rounds: Secret,
        }),
        (Some((Secret, Secret)), None, None)
    ));
    assert!(matches!(
        parts_of_stage(Stage::Accepted(Box::new(held(key)))),
        (None, Some(_), None)
    ));
    assert!(matches!(parts_of_stage(Stage::Over), (None, None, None)));

    let wiped = held_by_end(WaitEnd::Wiped(WipeReason::Revoked));
    assert_eq!(wiped.err(), Some(WipeReason::Revoked));
    assert!(held_by_step(WaitStep::Waiting).is_none());
    assert!(matches!(
        held_by_registration(RegisterOutcome::Registered(Secret)),
        Ok(Secret)
    ));
    let cut_off = held_by_registration(RegisterOutcome::CutOff(WipeReason::Cancelled));
    assert_eq!(cut_off.err(), Some(WipeReason::Cancelled));

    // A waiting or linked device holds a verified list, which only a signed
    // record makes, and the machine a monotonic clock, which only the platform
    // makes: their fields are bound by the types of these functions alone.
    let _: fn(Waiting<Secret, Secret>) -> WaitingParts = parts_of_waiting;
    let _: fn(Linked<Secret, Secret>) -> LinkedParts = parts_of_linked;
    let _: fn(Machine<Secret, Secret, Secret, Secret, Secret>) -> MachineParts = parts_of_machine;
}

#[test]
fn the_holders_of_the_machine_implement_no_copy_or_print() {
    assert_no_copy_or_print!(
        Machine<Printable, Printable, Printable, Printable, Printable>,
        Stage<Printable, Printable, Printable, Printable>,
        Held<Printable, Printable>,
        Waiting<Printable, Printable>,
        Linked<Printable, Printable>,
        WaitEnd<Printable, Printable>,
        WaitStep<Printable, Printable>,
        RegisterOutcome<Printable>,
    );

    // The stand-in itself copies and prints, so the probes above would see a
    // derive on any of the holders.
    let printable = Printable;
    let copy = printable.clone();
    assert_eq!(format!("{printable} {copy:?}"), "printable Printable");
}
