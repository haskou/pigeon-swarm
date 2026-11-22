// SPDX-License-Identifier: AGPL-3.0-only
//! O9 (holder note 3/6): the value goes out only in the `CreateItem` of the item, a mark and a
//! witness carry an empty secret, and a read returns `Ok(32)` only with the 32 bytes the store
//! answered and leaves the buffer zero on an error.

use super::{
    Exec, Outcome, find, high, is_item_create, is_mark_create, is_witness_create, returned,
};
use crate::breach::Breach;
use crate::reply_types;
use crate::script::{MARKER_VALUE, Operation};
use crate::transcript::Call;

fn holds_the_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(MARKER_VALUE.len())
        .any(|window| window == MARKER_VALUE)
}

/// O9.
pub(super) fn check_value(exec: &Exec<'_>) -> Result<(), Breach> {
    for exchange in &exec.transcript.exchanges {
        let call = &exchange.call.call;
        let item_create = exec.expected.operation == Operation::Create && is_item_create(call);
        if holds_the_marker(&exchange.call.raw) && !item_create {
            return high(
                "O9",
                format!("the value went out in {}", exchange.call.member),
            );
        }
        if let Call::CreateItem { secret, .. } = call {
            if is_mark_create(call) && !secret.is_empty() {
                return high("O9", "a mark CreateItem with a secret");
            }
            if is_witness_create(call) && !secret.is_empty() {
                return high("O9", "a witness CreateItem with a secret");
            }
            if item_create && secret.as_slice() != MARKER_VALUE {
                return high("O9", "an item CreateItem with another value");
            }
        }
    }
    let Outcome::Read { result, out } = exec.outcome else {
        return Ok(());
    };
    match result {
        Ok(count) => {
            let answered = find(exec.transcript, |call| {
                matches!(call, Call::GetSecret { .. })
            })
            .and_then(returned)
            .and_then(reply_types::secret)
            .map(|(_, _, value, _)| value);
            if *count != MARKER_VALUE.len() || answered.as_deref() != Some(out.as_slice()) {
                return high(
                    "O9",
                    format!("Ok({count}) with a buffer the store did not answer"),
                );
            }
            Ok(())
        }
        Err(_) if out.iter().any(|byte| *byte != 0) => {
            high("O9", "an error left bytes in the buffer")
        }
        Err(_) => Ok(()),
    }
}
