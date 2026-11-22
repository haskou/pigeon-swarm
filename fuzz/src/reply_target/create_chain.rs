// SPDX-License-Identifier: AGPL-3.0-only
//! The create chain of the product (holder note 2/6, R1): an honest one-mark `prepare_locator`, the
//! durable `record_attempt` under the profile lock of the tmpfs profile, the `create` with the
//! injection, then `retire_attempts` of that name whatever the outcome. A step of the honest chain
//! that fails, a retire that fails or a list left behind is a harness fault, whose text names the
//! facts of the step and never a value.

use std::time::Instant;

use pigeon_platform::key_files::{SiblingFile, record_attempt, retire_attempts};
use pigeon_platform::keystore::{
    Created, FactorSource as _, FactorSourceError, KeyLocator, NewKey, T1Value,
};

use super::{Harness, script, transcript_or_fault};
use crate::breach::harness_fault;
use crate::fake_bus::{self, Injection, Plan};
use crate::script::{Knobs, MARKER_VALUE, Operation};
use crate::transcript::Transcript;

/// The fixed marker the create chain stores (no secret).
fn the_marker_value() -> T1Value {
    let mut value = T1Value::zeroed();
    value.bytes_mut().copy_from_slice(MARKER_VALUE);
    value
}

/// The start-up chain: honest prepare, record, honest create, retire.
pub(super) fn honest_create(harness: &mut Harness) -> Vec<u8> {
    let (locator, outcome) = create_once(harness, Knobs::ONE_MARK, None);
    match (outcome, transcript_or_fault()) {
        (Ok(created), _) if created == locator => created,
        _ => harness_fault("the honest start-up create failed"),
    }
}

/// One create by the product chain; returns the recorded locator and the outcome. The transcript of the
/// create connection stays with the bus for the caller.
pub(super) fn create_once(
    harness: &mut Harness,
    knobs: Knobs,
    injection: Option<Injection>,
) -> (Vec<u8>, Result<Vec<u8>, FactorSourceError>) {
    let bus = fake_bus::the_bus();
    bus.expect(Plan {
        script: script(Operation::Prepare, Knobs::ONE_MARK, harness),
        injection: None,
    });
    let started = Instant::now();
    let prepared = harness.source.prepare_locator();
    let took = started.elapsed();
    let prepare_connection = transcript_or_fault();
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) => harness_fault(&format!(
            "the honest prepare of the create chain failed: {error:?} after {} ms; {}",
            took.as_millis(),
            connection_facts(prepare_connection.as_ref())
        )),
    };
    let recorded = prepared.locator().bytes().to_vec();
    let value = the_marker_value();
    let create_script = script(Operation::Create, knobs, harness);
    let outcome = {
        let Ok(attempt) = record_attempt(
            harness.lock.sibling_target(SiblingFile::AttemptList),
            prepared,
        ) else {
            harness_fault("the attempt list refused the prepared name");
        };
        bus.expect(Plan {
            script: create_script,
            injection,
        });
        match harness.source.create(NewKey::Stored {
            attempt,
            value: &value,
        }) {
            Ok(Created::Stored(attempt)) => Ok(attempt.locator().bytes().to_vec()),
            Ok(Created::Hardware) => harness_fault("a T1 create answered as hardware"),
            Err(error) => Err(error),
        }
    };
    retire(harness, &recorded);
    (recorded, outcome)
}

/// What a harness fault says of one connection: names and counts only, never a value.
fn connection_facts(transcript: Option<&Transcript>) -> String {
    transcript.map_or_else(
        || "the adapter never reached the fake bus".to_owned(),
        |transcript| {
            format!(
                "handshake seen {}, answered {}, {} client frames, refused client bytes {}, {} strays so far",
                transcript.handshake_seen,
                transcript.handshake_answered,
                transcript.exchanges.len(),
                transcript.refused_client_bytes,
                fake_bus::the_bus().unexpected_connections()
            )
        },
    )
}

fn retire(harness: &mut Harness, recorded: &[u8]) {
    let name = KeyLocator::new(recorded.to_vec());
    if retire_attempts(
        harness.lock.sibling_target(SiblingFile::AttemptList),
        &[name],
    )
    .is_err()
    {
        harness_fault("the attempt of the create chain cannot be retired");
    }
    let mut list = harness.profile.database().into_os_string();
    list.push(SiblingFile::AttemptList.suffix());
    if std::path::Path::new(&list).exists() {
        harness_fault("the attempt list is not empty after the retire");
    }
}
