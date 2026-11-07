// SPDX-License-Identifier: AGPL-3.0-only
//! The contract of `HeldSessions` (ADR 0011 section 2.6, decrypt-then-bind list, step 3): a lookup that
//! cannot read the store fails the open or the bind, and a lookup that answers
//! with another device's session is refused. The sessions and the libsignal
//! opens are real; only the lookup (the port of the session store) fails on
//! purpose.

use std::cell::Cell;

use super::*;
use crate::session::fixture::{Party, Published, SEED_A, SEED_B, binding_of, clock, receive_first};

/// A lookup over real sessions that fails from its `fail_from`th call on (the
/// first call is number 1), as a store whose read breaks does.
struct FailingFrom {
    sessions: Vec<Session>,
    fail_from: usize,
    calls: Cell<usize>,
}

impl FailingFrom {
    fn over(sessions: Vec<Session>, fail_from: usize) -> Self {
        Self {
            sessions,
            fail_from,
            calls: Cell::new(0),
        }
    }
}

impl HeldSessions for FailingFrom {
    fn held_session(&self, device: &RemoteDevice) -> Result<Option<&Session>, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if self.calls.get() >= self.fail_from {
            return Err(CryptoError::Internal);
        }
        self.sessions.held_session(device)
    }
}

/// A lookup that answers every device with the same session.
struct AnswersWith(Session);

impl HeldSessions for AnswersWith {
    fn held_session(&self, _device: &RemoteDevice) -> Result<Option<&Session>, CryptoError> {
        Ok(Some(&self.0))
    }
}

fn open<'a>(
    bob: &'a Party,
    private: &'a PrivatePrekeys,
    sender: &ProvisionalSender,
    held: &'a dyn HeldSessions,
    ciphertext: &[u8],
) -> Result<UnboundFirstMessage<'a>, CryptoError> {
    UnboundFirstMessage::open(bob.receiver(private), sender, held, ciphertext, clock())
}

#[test]
fn a_lookup_that_fails_makes_open_fail_before_any_open() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let sender = ProvisionalSender::held(&alice.contact);

    let broken = FailingFrom::over(Vec::new(), 1);
    let refused = open(&bob, &published.private, &sender, &broken, &first);
    assert_eq!(refused.err(), Some(CryptoError::Internal));

    // Control: the same message opens when the lookup works.
    let working = FailingFrom::over(Vec::new(), usize::MAX);
    assert!(open(&bob, &published.private, &sender, &working, &first).is_ok());
}

#[test]
fn a_lookup_that_fails_on_its_second_call_makes_bind_fail() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    // The list attached to the message names another holder of the id than
    // the one Bob held: bind reads the lookup a second time, for the new holder.
    let old_holder = Party::of(SEED_A, 1);
    let sender = ProvisionalSender::held(&old_holder.contact);

    let breaks_on_bind = FailingFrom::over(Vec::new(), 2);
    let unbound = open(&bob, &published.private, &sender, &breaks_on_bind, &first).unwrap();
    let binding = binding_of(&unbound);
    let refused = unbound.bind(&alice.contact, &binding);
    assert_eq!(
        refused.err(),
        Some(BindingError::Crypto(CryptoError::Internal))
    );

    // Control: the same bind passes when the lookup keeps working.
    let working = FailingFrom::over(Vec::new(), usize::MAX);
    let unbound = open(&bob, &published.private, &sender, &working, &first).unwrap();
    let binding = binding_of(&unbound);
    assert!(unbound.bind(&alice.contact, &binding).is_ok());
}

/// Bob's session with `party`, as `party` started it and Bob answered.
fn session_of_bob_with(party: &Party, bob: &Party, published: &Published) -> Session {
    let mut at_party = party.initiate(bob, published, clock());
    let first = party.send_first(&mut at_party, b"one");
    receive_first(bob, &published.private, party, &Vec::new(), &first)
        .unwrap()
        .session
}

#[test]
fn a_lookup_that_answers_with_another_devices_session_is_refused_by_open() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    // Another holder of Alice's id: a session that would open the message if it
    // were accepted as the record of the device the lookup was asked about.
    let other_holder = Party::of(SEED_A, 1);
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let wrong = AnswersWith(session_of_bob_with(&other_holder, &bob, &published));
    let sender = ProvisionalSender::held(&alice.contact);

    let refused = open(&bob, &published.private, &sender, &wrong, &first);
    assert_eq!(refused.err(), Some(CryptoError::Internal));
}

#[test]
fn a_lookup_that_answers_with_another_devices_session_is_refused_by_the_reopen_in_bind() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let other_holder = Party::of(SEED_A, 1);
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let wrong = AnswersWith(session_of_bob_with(&other_holder, &bob, &published));
    // No holder is known, so `open` reads nothing; `bind` reads the record of
    // the bound device and gets the session of the other holder instead.
    let sender = ProvisionalSender::unknown(alice.contact.account_id(), alice.device_id);

    let unbound = open(&bob, &published.private, &sender, &wrong, &first).unwrap();
    let binding = binding_of(&unbound);
    let refused = unbound.bind(&alice.contact, &binding);
    assert_eq!(
        refused.err(),
        Some(BindingError::Crypto(CryptoError::Internal))
    );
}
