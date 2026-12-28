// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::{identity_records::AccountKeys, mothers, safety_number::SafetyNumber};

use super::*;

const KEY_ONE: PqKeyBytes = [1; PQ_PUBLIC_KEY_LEN];
const KEY_TWO: PqKeyBytes = [2; PQ_PUBLIC_KEY_LEN];

/// The bytes a test record holds; the layout is the store's, so the tests only need a value.
const RECORD_BYTES: [u8; 3] = [9, 8, 7];

fn own() -> AccountKeys {
    mothers::account_keys_a().unwrap()
}

fn contact() -> AccountKeys {
    mothers::account_keys_b().unwrap()
}

fn right_number() -> String {
    SafetyNumber::between(&own(), &contact())
        .unwrap()
        .digits()
        .to_owned()
}

/// The number of the own account and a third account: well formed, and not the contact's.
fn wrong_number() -> String {
    SafetyNumber::between(&own(), &mothers::account_keys_c().unwrap())
        .unwrap()
        .digits()
        .to_owned()
}

fn state(
    verified: bool,
    conflict: Option<&PqKeyBytes>,
    acknowledged: Option<&PqKeyBytes>,
) -> TrustState {
    TrustState::new(verified, conflict, acknowledged).unwrap()
}

/// The read of `subject`: no record, or `held` stored under `RECORD_BYTES`.
fn read_of(subject: &AccountKeys, held: Option<TrustState>) -> TrustRead {
    match held {
        None => TrustRead::absent(*subject.account_id()),
        Some(held) => TrustRead::stored(*subject.account_id(), RECORD_BYTES.to_vec(), |_| {
            Ok::<_, TrustStateMalformed>(held)
        })
        .unwrap(),
    }
}

fn verify(held: Option<TrustState>, typed: &str) -> Result<TrustVerdict, TrustRefusal> {
    let (own, contact) = (own(), contact());
    let check = NumberCheck {
        own: &own,
        contact: &contact,
        typed,
    };
    decide(&read_of(&contact, held), TrustStep::Verify(check))
}

fn reconfirm(held: Option<TrustState>, typed: &str) -> Result<TrustVerdict, TrustRefusal> {
    let (own, contact) = (own(), contact());
    let check = NumberCheck {
        own: &own,
        contact: &contact,
        typed,
    };
    decide(&read_of(&contact, held), TrustStep::Reconfirm(check))
}

fn mark(held: Option<TrustState>, key: &PqKeyBytes) -> Result<TrustVerdict, TrustRefusal> {
    decide(&read_of(&contact(), held), TrustStep::Mark(key))
}

#[test]
fn a_state_no_writer_produces_is_refused() {
    let refused = |verified, conflict, acknowledged| {
        TrustState::new(verified, conflict, acknowledged).unwrap_err()
    };
    assert_eq!(refused(false, None, None), TrustStateMalformed);
    assert_eq!(refused(false, None, Some(&KEY_ONE)), TrustStateMalformed);
    assert_eq!(
        refused(true, Some(&KEY_ONE), Some(&KEY_ONE)),
        TrustStateMalformed
    );
    assert_eq!(
        refused(false, Some(&KEY_ONE), Some(&KEY_TWO)),
        TrustStateMalformed
    );
}

#[test]
fn every_other_state_is_kept_as_given() {
    let full = state(true, Some(&KEY_ONE), Some(&KEY_TWO));
    assert!(full.verified());
    assert_eq!(full.conflict(), Some(&KEY_ONE));
    assert_eq!(full.acknowledged(), Some(&KEY_TWO));
    let unverified_mark = state(false, Some(&KEY_ONE), None);
    assert!(!unverified_mark.verified());
    assert_eq!(unverified_mark.conflict(), Some(&KEY_ONE));
    assert_eq!(unverified_mark.acknowledged(), None);
    let verified = state(true, None, None);
    assert!(verified.verified());
    assert_eq!(verified.conflict(), None);
    assert_eq!(
        state(true, None, Some(&KEY_ONE)).acknowledged(),
        Some(&KEY_ONE)
    );
}

#[test]
fn the_debug_of_a_state_names_no_key_byte() {
    let printed = format!("{:?}", state(true, Some(&KEY_ONE), Some(&KEY_TWO)));
    assert_eq!(
        printed,
        "TrustState { verified: true, conflict: true, acknowledged: true }"
    );
}

#[test]
fn the_debug_of_a_read_and_a_verdict_prints_the_record_length_and_no_byte() {
    let record = vec![0xAB; 5000];
    let contact = contact();
    let read = TrustRead::stored(*contact.account_id(), record, |_| {
        Ok::<_, TrustStateMalformed>(state(true, None, None))
    })
    .unwrap();
    let verdict = decide(&read, TrustStep::Mark(&KEY_ONE)).unwrap();

    let read_printed = format!("{read:?}");
    let verdict_printed = format!("{verdict:?}");

    assert!(read_printed.contains("bytes_len: 5000"), "{read_printed}");
    assert!(verdict_printed.contains("read_len: Some(5000)"));
    for printed in [read_printed, verdict_printed] {
        assert!(!printed.contains("171, 171"), "{printed}");
        assert!(printed.len() < 600, "{printed}");
    }
}

#[test]
fn a_contact_with_no_record_is_unverified_and_not_changed() {
    let read = read_of(&contact(), None);
    assert!(!read.is_stored());
    assert!(!read.verified());
    assert!(!read.changed());
    assert_eq!(read.acknowledged(), None);
    assert_eq!(read.state(), None);
    assert_eq!(read.subject(), contact().account_id());
}

#[test]
fn a_read_reports_the_state_of_its_record() {
    let held = state(true, Some(&KEY_ONE), Some(&KEY_TWO));
    let read = read_of(&contact(), Some(held.clone()));
    assert!(read.is_stored());
    assert!(read.verified());
    assert!(read.changed());
    assert_eq!(read.acknowledged(), Some(&KEY_TWO));
    assert_eq!(read.state(), Some(&held));
}

#[test]
fn verified_and_changed_are_independent_in_a_read() {
    let marked_only = read_of(&contact(), Some(state(false, Some(&KEY_ONE), None)));
    assert!(marked_only.changed() && !marked_only.verified());
    let verified_only = read_of(&contact(), Some(state(true, None, None)));
    assert!(verified_only.verified() && !verified_only.changed());
}

#[test]
fn a_read_of_bytes_the_decoder_refuses_is_the_refusal_of_the_decoder() {
    let refused = TrustRead::stored(*contact().account_id(), vec![0xFF], |_| {
        Err::<TrustState, _>("canonical form")
    });
    assert_eq!(refused.unwrap_err(), "canonical form");
}

#[test]
fn a_verify_of_an_unverified_contact_with_the_right_number_verifies_it() {
    let verdict = verify(None, &right_number()).unwrap();
    assert_eq!(verdict.transition(), Transition::Verify);
    assert_eq!(verdict.next_state(), Some(&state(true, None, None)));
    assert_eq!(verdict.subject(), contact().account_id());
    assert_eq!(verdict.read_bytes(), None);
}

#[test]
fn a_verify_with_a_wrong_number_is_a_mismatch_and_the_right_one_is_the_twin() {
    assert_eq!(
        verify(None, &wrong_number()).unwrap_err(),
        TrustRefusal::NumberMismatch
    );
    assert_eq!(verify(None, "").unwrap_err(), TrustRefusal::NumberMismatch);
    assert!(verify(None, &right_number()).is_ok());
}

#[test]
fn a_verify_of_a_contact_marked_changed_asks_for_the_reconfirm_before_the_number() {
    let marked = || Some(state(true, Some(&KEY_ONE), None));
    assert_eq!(
        verify(marked(), &right_number()).unwrap_err(),
        TrustRefusal::ReconfirmRequired
    );
    assert_eq!(
        verify(marked(), &wrong_number()).unwrap_err(),
        TrustRefusal::ReconfirmRequired
    );
    let unverified_mark = Some(state(false, Some(&KEY_ONE), None));
    assert_eq!(
        verify(unverified_mark, &right_number()).unwrap_err(),
        TrustRefusal::ReconfirmRequired
    );
}

#[test]
fn a_verify_of_a_verified_contact_writes_nothing_after_the_number_matches() {
    let held = || Some(state(true, None, None));
    let verdict = verify(held(), &right_number()).unwrap();
    assert_eq!(verdict.transition(), Transition::Unchanged);
    assert_eq!(verdict.next_state(), None);
    assert_eq!(verdict.read_bytes(), Some(RECORD_BYTES.as_slice()));
    assert_eq!(
        verify(held(), &wrong_number()).unwrap_err(),
        TrustRefusal::NumberMismatch
    );
}

#[test]
fn a_reconfirm_of_a_changed_contact_clears_the_mark_and_acknowledges_the_changed_key() {
    let held = Some(state(true, Some(&KEY_ONE), Some(&KEY_TWO)));
    let verdict = reconfirm(held, &right_number()).unwrap();
    assert_eq!(verdict.transition(), Transition::Reconfirm);
    assert_eq!(
        verdict.next_state(),
        Some(&state(true, None, Some(&KEY_ONE)))
    );
    assert_eq!(verdict.read_bytes(), Some(RECORD_BYTES.as_slice()));
    assert_eq!(verdict.subject(), contact().account_id());
}

#[test]
fn a_reconfirm_of_an_unverified_changed_contact_makes_it_verified() {
    let held = Some(state(false, Some(&KEY_ONE), None));
    let verdict = reconfirm(held, &right_number()).unwrap();
    assert_eq!(
        verdict.next_state(),
        Some(&state(true, None, Some(&KEY_ONE)))
    );
}

#[test]
fn a_reconfirm_of_a_contact_not_marked_changed_is_refused_before_the_number() {
    for held in [
        None,
        Some(state(true, None, None)),
        Some(state(true, None, Some(&KEY_ONE))),
    ] {
        assert_eq!(
            reconfirm(held, &wrong_number()).unwrap_err(),
            TrustRefusal::NotChanged
        );
    }
}

#[test]
fn a_reconfirm_with_a_wrong_number_is_a_mismatch_and_the_right_one_is_the_twin() {
    let held = || Some(state(true, Some(&KEY_ONE), None));
    assert_eq!(
        reconfirm(held(), &wrong_number()).unwrap_err(),
        TrustRefusal::NumberMismatch
    );
    assert!(reconfirm(held(), &right_number()).is_ok());
}

#[test]
fn keys_that_are_not_those_of_the_contact_read_are_refused_first() {
    let (own, other) = (own(), mothers::account_keys_c().unwrap());
    let typed = SafetyNumber::between(&own, &other)
        .unwrap()
        .digits()
        .to_owned();
    let check = NumberCheck {
        own: &own,
        contact: &other,
        typed: &typed,
    };
    let held = || read_of(&contact(), Some(state(true, Some(&KEY_ONE), None)));
    for step in [TrustStep::Verify(check), TrustStep::Reconfirm(check)] {
        assert_eq!(
            decide(&held(), step).unwrap_err(),
            TrustRefusal::NotTheContact
        );
    }
    // The twin: the same typed number of the matching keys is decided.
    let matching = NumberCheck {
        own: &own,
        contact: &other,
        typed: &typed,
    };
    let read = read_of(&other, Some(state(true, Some(&KEY_ONE), None)));
    assert!(decide(&read, TrustStep::Reconfirm(matching)).is_ok());
}

#[test]
fn a_mark_keeps_the_verified_bit_and_the_acknowledged_key() {
    let held = Some(state(true, None, Some(&KEY_ONE)));
    let verdict = mark(held, &KEY_TWO).unwrap();
    assert_eq!(verdict.transition(), Transition::Mark);
    assert_eq!(
        verdict.next_state(),
        Some(&state(true, Some(&KEY_TWO), Some(&KEY_ONE)))
    );
    assert_eq!(verdict.read_bytes(), Some(RECORD_BYTES.as_slice()));
}

#[test]
fn a_mark_of_a_contact_with_no_record_makes_an_unverified_marked_record() {
    let verdict = mark(None, &KEY_ONE).unwrap();
    assert_eq!(
        verdict.next_state(),
        Some(&state(false, Some(&KEY_ONE), None))
    );
    assert_eq!(verdict.read_bytes(), None);
    assert_eq!(verdict.subject(), contact().account_id());
}

#[test]
fn a_mark_with_the_acknowledged_key_would_make_a_state_no_writer_produces() {
    let held = Some(state(true, None, Some(&KEY_ONE)));
    assert_eq!(
        mark(held, &KEY_ONE).unwrap_err(),
        TrustRefusal::Malformed(TrustStateMalformed)
    );
}

#[test]
fn the_send_gate_follows_verified_and_changed() {
    let gate = |held| send_gate(&read_of(&contact(), held));
    assert_eq!(gate(None), Ok(SendGate::Clear));
    assert_eq!(gate(Some(state(true, None, None))), Ok(SendGate::Clear));
    assert_eq!(
        gate(Some(state(true, None, Some(&KEY_ONE)))),
        Ok(SendGate::Clear)
    );
    assert_eq!(
        gate(Some(state(false, Some(&KEY_ONE), None))),
        Ok(SendGate::Warn)
    );
    assert_eq!(
        gate(Some(state(true, Some(&KEY_ONE), None))),
        Err(VerifiedIdentityChanged)
    );
}

#[test]
fn only_a_warn_gate_carries_the_warning() {
    assert!(SendGate::Warn.warns());
    assert!(!SendGate::Clear.warns());
}

/// Every row of the rule: whether the account is an accepted correspondent, its trust state, and
/// whether it is accepted.
#[test]
fn an_account_marked_changed_is_accepted_only_when_it_was_one_before() {
    let acknowledged = |conflict| Some(state(true, conflict, Some(&KEY_TWO)));
    let rows = vec![
        (false, None, true),
        (false, Some(state(true, None, None)), true),
        (false, acknowledged(None), true),
        (false, Some(state(false, Some(&KEY_ONE), None)), false),
        (false, Some(state(true, Some(&KEY_ONE), None)), false),
        (false, acknowledged(Some(&KEY_ONE)), false),
        (true, None, true),
        (true, Some(state(true, None, None)), true),
        (true, acknowledged(None), true),
        (true, Some(state(false, Some(&KEY_ONE), None)), true),
        (true, Some(state(true, Some(&KEY_ONE), None)), true),
        (true, acknowledged(Some(&KEY_ONE)), true),
    ];

    for (correspondent, held, accepted) in rows {
        let read = read_of(&contact(), held);

        let gate = accept_gate(correspondent, &read);

        let expected = if accepted {
            Ok(())
        } else {
            Err(ChangedIdentityNotAccepted)
        };
        assert_eq!(gate, expected, "correspondent: {correspondent}, {read:?}");
    }
}
