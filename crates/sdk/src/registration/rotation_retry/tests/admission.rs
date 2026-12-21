// SPDX-License-Identifier: AGPL-3.0-only
//! The registrations of the rotation run never carry the admission token of an invitation, an insert
//! or a replace: the token is the business of the first registration of the inbox path.

use pigeon_platform::clock::ManualClock;
use pigeon_proto::identity_records::NetworkId;

use super::super::Turn;
use super::scene::RotationNode;
use crate::registration::{RegisterKind, Resend, RotationRegisterRetry};

fn may_carry(kind: RegisterKind) -> bool {
    let retry = RotationRegisterRetry::new();
    let network = NetworkId::new(b"net-a".to_vec()).unwrap();
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let turn = Turn {
        retry: &retry,
        network: &network,
        kind,
        clock: &clock,
        first_send: true,
        signed: None,
    };
    Resend::<RotationNode>::may_carry_admission(&turn)
}

#[test]
fn no_registration_of_the_rotation_run_may_carry_the_token() {
    assert!(!may_carry(RegisterKind::Insert));
    assert!(!may_carry(RegisterKind::Replace));
}
