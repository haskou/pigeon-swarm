// SPDX-License-Identifier: AGPL-3.0-only
//! The two set-ups of a hybrid hardware key as this crate reaches them: with its
//! ports and the charter only it mints. No adapter of such a key is wired here,
//! so each call is given the credential store, which is of another kind.

use pigeon_crypto::{
    error::LocalProtectionError,
    factor::FactorError,
    local_protection::{
        PasswordRule, UnlockEnvironment,
        factor_modes::hardware_key::{create_with_new_hardware_key, rewrap_onto_new_hardware_key},
    },
    password::Password,
};
use pigeon_key_protection::{draft::new_draft, ports::Ports, test_support::TestPorts};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::{clock::SystemClock, keystore::TemporaryReason};

use crate::support::{PASSWORD, Tier, seed};

const WRONG_ADAPTER: Option<LocalProtectionError> = Some(LocalProtectionError::Factor(
    FactorError::Temporary(TemporaryReason::WrongAdapter),
));

fn environment<'a>(ports: &'a Ports<'a>) -> UnlockEnvironment<'a> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: ports.memory,
        clock: ports.clock,
        budget: ports.budget,
        upgrade_gate: ports.upgrade_gate,
        kdf_cost: ports.kdf_cost,
    }
}

#[test]
fn a_new_root_key_is_never_set_up_with_the_credential_store_as_the_hardware_key() {
    let (test_ports, store) = (TestPorts::default(), Tier::OsKeychain.store());
    let ports = test_ports.ports();
    let created = create_with_new_hardware_key(
        &Password::for_set(PASSWORD).unwrap(),
        &store,
        &seed(),
        &SystemClock,
        &environment(&ports),
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(created.err(), WRONG_ADAPTER);
    assert_eq!(store.calls(), Vec::new(), "the store is asked nothing");
}

/// The link of a new device: the draft's root key, which no caller holds.
#[test]
fn a_linked_root_key_is_never_moved_onto_the_credential_store_as_the_hardware_key() {
    let (test_ports, store) = (TestPorts::default(), Tier::OsKeychain.store());
    let ports = test_ports.ports();
    let draft = new_draft(PASSWORD, &seed(), &ports).unwrap();
    let moved = rewrap_onto_new_hardware_key(
        &draft.wrapped_root_key,
        &draft.wrapped_database_key,
        &Password::for_set(PASSWORD).unwrap(),
        &store,
        &environment(&ports),
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(moved.err(), WRONG_ADAPTER);
    assert_eq!(store.calls(), Vec::new(), "the store is asked nothing");
}
