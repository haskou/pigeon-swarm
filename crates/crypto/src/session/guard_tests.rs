// SPDX-License-Identifier: AGPL-3.0-only
//! The plain `encrypt` and `decrypt` cannot bypass CB1 (ADR 0011 section 2.6,
//! I1 and V5; card PS-482): a device-bound session refuses to seal a
//! session-starting state without the binding and refuses to open a
//! `PreKeySignalMessage` without `bind`, and a refusal changes nothing. The
//! account-only forms, which have no device key, keep working until the removal
//! slice. Real libsignal sessions, real keys; no doubles.

use super::*;
use crate::prekeys::generate_prekeys_with_registration_id;
use crate::session::fixture::{Party, SEED_A, SEED_B, clock, receive_first};

fn alice_and_bob() -> (Party, Party) {
    (Party::of(SEED_A, 1), Party::of(SEED_B, 2))
}

#[test]
fn encrypt_refuses_a_session_starting_state_of_a_device_bound_session() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());

    assert_eq!(
        at_alice.encrypt(b"no binding").err(),
        Some(CryptoError::BindingRequired)
    );
    // The refusal changed nothing: the state still seals with its binding, and
    // that message opens.
    let first = alice.send_first(&mut at_alice, b"with binding");
    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    assert_eq!(&bound.plaintext[64..], b"with binding");
}

#[test]
fn encrypt_works_again_once_the_state_decrypted_a_reply() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    // The responder's state was started by the peer: it is never
    // session-starting here, so its replies seal with the plain call.
    let reply = at_bob.encrypt(b"hi").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"hi");

    let next = at_alice.encrypt(b"after the reply").unwrap();
    assert_eq!(&**at_bob.decrypt(&next).unwrap(), b"after the reply");
}

#[test]
fn decrypt_refuses_a_prekey_message_on_a_bound_session_and_changes_nothing() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let second = alice.send_first(&mut at_alice, b"two");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;

    // Message two is still a `PreKeySignalMessage`: it needs its own bind.
    assert_eq!(
        at_bob.decrypt(&second).err(),
        Some(CryptoError::BindingRequired)
    );
    // The refusal left the session working, and the message opens the way it
    // must, through `bind` over the held session.
    let held = vec![at_bob];
    let bound = receive_first(&bob, &published.private, &alice, &held, &second).unwrap();
    assert_eq!(&bound.plaintext[64..], b"two");
}

#[test]
fn decrypt_refuses_a_prekey_message_on_a_session_accepted_from_a_device() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut accepted =
        Session::accept_from_device(&bob.identity, &published.private, &alice.contact, clock())
            .unwrap();

    assert_eq!(
        accepted.decrypt(&first).err(),
        Some(CryptoError::BindingRequired)
    );
}

#[test]
fn the_account_only_forms_keep_sealing_and_opening_first_messages() {
    let alice = Party::of(SEED_A, 1);
    let bob = Party::of(SEED_B, 2);
    let bob_account = AccountId::of(&bob.identity.public_key().unwrap());
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob.identity,
        bob.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();
    let mut at_alice = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let mut at_bob = Session::accept(
        &bob.identity,
        &private,
        alice.contact.account_id(),
        alice.device_id,
        clock(),
    )
    .unwrap();

    let first = at_alice.encrypt(b"legacy first message").unwrap();
    assert_eq!(&**at_bob.decrypt(&first).unwrap(), b"legacy first message");
    let reply = at_bob.encrypt(b"legacy reply").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"legacy reply");
}

#[test]
fn only_the_open_that_starts_a_state_spends_the_one_time_prekey() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let named = published.private.one_time_prekey_ids()[0];
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let second = alice.send_first(&mut at_alice, b"two");

    let fresh = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    assert_eq!(fresh.spent_one_time_prekey_id, Some(named));

    // Message two still names the same prekey on the wire, but the held record
    // already has the state: nothing was spent, whatever the wrapper says.
    let held = vec![fresh.session];
    let continuing = receive_first(&bob, &published.private, &alice, &held, &second).unwrap();
    assert_eq!(continuing.spent_one_time_prekey_id, None);
}

/// What each constructor gives, side by side: a session that started here seals
/// its first message with `encrypt`, a session that accepts one opens it with
/// `decrypt`. The two account-only constructors are the only ones for which that
/// works; for every device-bound session it is refused.
#[test]
fn the_account_only_constructors_are_the_only_way_around_the_guard() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let bob_account = AccountId::of(&bob.identity.public_key().unwrap());
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob.identity,
        bob.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();

    // Initiators: only `initiate_with_registration_id` may seal without binding.
    let mut account_only_initiator = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let mut device_bound_initiator = alice.initiate(&bob, &published, clock());
    assert!(account_only_initiator.encrypt(b"x").is_ok());
    assert_eq!(
        device_bound_initiator.encrypt(b"x").err(),
        Some(CryptoError::BindingRequired)
    );

    // Responders: only `accept` may open a session-starting message unbound.
    let first_for_account_only = account_only_initiator.encrypt(b"y").unwrap();
    let first_for_device_bound = alice.send_first(&mut device_bound_initiator, b"y");
    let mut account_only_responder = Session::accept(
        &bob.identity,
        &private,
        alice.contact.account_id(),
        alice.device_id,
        clock(),
    )
    .unwrap();
    let mut accepted_from_device =
        Session::accept_from_device(&bob.identity, &published.private, &alice.contact, clock())
            .unwrap();
    let mut bound = receive_first(
        &bob,
        &published.private,
        &alice,
        &Vec::new(),
        &first_for_device_bound,
    )
    .unwrap()
    .session;
    assert!(
        account_only_responder
            .decrypt(&first_for_account_only)
            .is_ok()
    );
    for refused in [&mut accepted_from_device, &mut bound] {
        assert_eq!(
            refused.decrypt(&first_for_device_bound).err(),
            Some(CryptoError::BindingRequired)
        );
    }
}

/// Where a source file names the account-only exemption.
#[derive(Debug, Default, PartialEq, Eq)]
struct ExemptionUses {
    /// Occurrences of the `AccountOnly` variant, in any path.
    variant: usize,
    /// Occurrences of the `account_only` identifier as a whole word, called or not.
    word: usize,
    /// Occurrences of the method call `.account_only()`.
    calls: usize,
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Counts the uses of the exemption in `source`. A longer identifier such as
/// `with_account_only_addresses` is not a use; a bare `account_only`, passed as a
/// function or called, is.
fn exemption_uses(source: &str) -> ExemptionUses {
    const WORD: &str = "account_only";
    let word = source
        .match_indices(WORD)
        .filter(|(start, _)| {
            let before = source[..*start].chars().next_back();
            let after = source[start + WORD.len()..].chars().next();
            !before.is_some_and(is_identifier_char) && !after.is_some_and(is_identifier_char)
        })
        .count();
    ExemptionUses {
        variant: source.matches("AccountOnly").count(),
        word,
        calls: source.matches(".account_only()").count(),
    }
}

/// How many method calls of the exemption the file may hold: `session.rs` holds
/// the two named constructors, every other file holds none.
const SESSION_FILE_ALLOWED_CALLS: usize = 2;

/// Why `source`, the file `name`, opts out of the guard where it must not, or
/// `None` when it is clean. `addressing.rs` defines the exemption and is not
/// scanned here.
fn exemption_leak(name: &str, source: &str) -> Option<String> {
    let allowed_calls = if name == "session.rs" {
        SESSION_FILE_ALLOWED_CALLS
    } else {
        0
    };
    let uses = exemption_uses(source);
    let expected = ExemptionUses {
        variant: 0,
        word: allowed_calls,
        calls: allowed_calls,
    };
    (uses != expected).then(|| format!("{name}: {uses:?}, allowed {expected:?}"))
}

/// Every `.rs` file under `directory`, recursively.
fn rust_files_under(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files_under(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The session module's sources: `session.rs` and everything under `session/`,
/// so a file added later is scanned without editing this test. This file holds
/// the fixtures below and `addressing.rs` defines the exemption: neither is scanned.
fn scanned_session_sources() -> Vec<(String, String)> {
    let source_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = vec![source_root.join("session.rs")];
    rust_files_under(&source_root.join("session"), &mut paths);
    paths
        .into_iter()
        .filter(|path| !path.ends_with("addressing.rs") && !path.ends_with("guard_tests.rs"))
        .map(|path| {
            let name = path
                .strip_prefix(&source_root)
                .unwrap()
                .display()
                .to_string()
                .replace('\\', "/");
            (name, std::fs::read_to_string(&path).unwrap())
        })
        .collect()
}

/// The exemption is written in two places only: the two constructors in
/// `session.rs`, plus its definition in `addressing.rs`. A new call of
/// `account_only()`, a new `Addressing::AccountOnly`, or either in a new file
/// fails here, so the exemption cannot spread without a reviewer seeing this
/// test change.
#[test]
fn nothing_but_the_two_account_only_constructors_opts_out_of_the_guard() {
    let sources = scanned_session_sources();
    let names: Vec<&str> = sources.iter().map(|(name, _)| name.as_str()).collect();
    for expected in ["session.rs", "session/handshake.rs", "session/binding.rs"] {
        assert!(
            names.contains(&expected),
            "{expected} not scanned: {names:?}"
        );
    }
    let leaks: Vec<String> = sources
        .iter()
        .filter_map(|(name, source)| exemption_leak(name, source))
        .collect();
    assert!(leaks.is_empty(), "{leaks:?}");

    let addressing = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/session/addressing.rs"),
    )
    .unwrap();
    assert_eq!(addressing.matches("Addressing::AccountOnly").count(), 1);
}

const TWO_CONSTRUCTORS: &str = "a(){ x.account_only() } b(){ y.account_only() }";

#[test]
fn the_exemption_scanner_accepts_the_two_constructors_in_session_rs() {
    assert_eq!(exemption_leak("session.rs", TWO_CONSTRUCTORS), None);
}

#[test]
fn the_exemption_scanner_flags_a_literal_variant_in_session_rs() {
    let escape = format!("{TWO_CONSTRUCTORS} c(){{ Addressing::AccountOnly }}");
    assert!(exemption_leak("session.rs", &escape).is_some());
}

#[test]
fn the_exemption_scanner_flags_a_third_call_in_session_rs() {
    let escape = format!("{TWO_CONSTRUCTORS} c(){{ z.account_only() }}");
    assert!(exemption_leak("session.rs", &escape).is_some());
}

#[test]
fn the_exemption_scanner_flags_the_method_passed_as_a_function() {
    let escape = format!("{TWO_CONSTRUCTORS} c(){{ f(Builder::account_only) }}");
    assert!(exemption_leak("session.rs", &escape).is_some());
}

#[test]
fn the_exemption_scanner_flags_a_call_in_a_file_added_under_session() {
    assert!(exemption_leak("session/new_file.rs", "fn f(){ x.account_only() }").is_some());
    assert!(exemption_leak("session/new_file.rs", "use A::AccountOnly;").is_some());
}

#[test]
fn the_exemption_scanner_ignores_longer_identifiers() {
    let source = "fn with_account_only_addresses_the_holder() {}";
    assert_eq!(exemption_leak("session/tests.rs", source), None);
}
