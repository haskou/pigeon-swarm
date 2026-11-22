// SPDX-License-Identifier: AGPL-3.0-only
//! The proofs that a proven absence counts and that a deletion left no witness (O5, O6;
//! spec section 3.15.5, The witness of a name): an absence of the item counts only with
//! the proof of absence, the mark of its name here and one unlocked witness of the name
//! listed after the proof; a deleted item leaves no witness once the witness search
//! after it lists none, or the `Delete` of the one it lists answered `/`.

use super::{
    Exec, error_of, find, healed, is_one_of, is_property, mark_is_here, returned, search_reply,
    search_with, service_exchanges, used_frames,
};
use crate::closed_list::{deleted_without_prompt, name_search, witness_search};
use crate::reply_types;
use crate::transcript::{Call, Exchange, Transcript};

/// A proven absence of the item that counts: the proof of [`absence_is_proven`] and the witness of
/// [`witness_is_here`] (O5 for key loss, O6 for `AbsentFinal`).
pub(super) fn absence_counts(exec: &Exec<'_>) -> Result<(), &'static str> {
    absence_is_proven(exec)?;
    witness_is_here(exec)
}

/// The facts of a proven absence of the item of the name (holder note 3/6, O5).
fn absence_is_proven(exec: &Exec<'_>) -> Result<(), &'static str> {
    let transcript = exec.transcript;
    if used_frames(transcript).any(|(_, exchange)| error_of(exchange).is_some()) {
        return Err("an error reply");
    }
    let name = exec.expected.name.ok_or("no name")?;
    let (unlocked, locked) = search_reply(search_with(transcript, &name_search(name)))
        .ok_or("no decoded name search")?;
    if !unlocked.is_empty() || locked != 0 {
        return Err("a name search that lists items");
    }
    let alias = find(transcript, |call| matches!(call, Call::ReadAlias { .. }))
        .and_then(returned)
        .and_then(reply_types::object_path)
        .ok_or("no decoded ReadAlias")?;
    if alias.as_str() == "/" {
        return Err("no default collection");
    }
    let collections = find(transcript, |call| {
        is_property(call, "org.freedesktop.Secret.Service", "Collections")
    })
    .and_then(returned)
    .and_then(reply_types::collections)
    .ok_or("no decoded Collections")?;
    if collections.is_empty() {
        return Err("no collection");
    }
    let flags: Vec<Option<bool>> = service_exchanges(transcript)
        .filter(|exchange| {
            is_property(
                &exchange.call.call,
                "org.freedesktop.Secret.Collection",
                "Locked",
            )
        })
        .map(|exchange| returned(exchange).and_then(reply_types::locked))
        .collect();
    if flags.len() != collections.len() || flags.iter().any(|flag| *flag != Some(false)) {
        return Err("a collection not proven unlocked");
    }
    mark_is_here(exec)
}

/// The used frames of `transcript` after the first one `after` matches: its Secret Service calls in
/// order, healed attempts excluded.
fn used_after(transcript: &Transcript, after: impl Fn(&Call) -> bool) -> Vec<&Exchange> {
    let healed = healed(transcript);
    service_exchanges(transcript)
        .filter(|exchange| !is_one_of(&healed, exchange))
        .skip_while(|exchange| !after(&exchange.call.call))
        .skip(1)
        .collect()
}

fn is_witness_search_of(call: &Call, name: &str) -> bool {
    matches!(call, Call::SearchItems { attributes } if *attributes == witness_search(name))
}

/// The witness of the name is here: a witness search after the proof of absence (its `Collections`
/// read) that lists exactly one unlocked witness and nothing locked (O5, O6).
fn witness_is_here(exec: &Exec<'_>) -> Result<(), &'static str> {
    let name = exec.expected.name.ok_or("no name")?;
    let after_the_proof = used_after(exec.transcript, |call| {
        is_property(call, "org.freedesktop.Secret.Service", "Collections")
    });
    let search = after_the_proof
        .into_iter()
        .find(|exchange| is_witness_search_of(&exchange.call.call, name));
    match search_reply(search) {
        Some((unlocked, 0)) if unlocked.len() == 1 => Ok(()),
        Some(_) => Err("a witness search that lists no single unlocked witness"),
        None => Err("no decoded witness search after the proof of absence"),
    }
}

/// The witness after a deleted item: a decoded witness search that lists nothing, or one unlocked
/// witness and a `Delete` of that path after it answered `/` (O6).
pub(super) fn witness_is_deleted(name: &str, after: &[&Exchange]) -> Result<(), &'static str> {
    let at = after
        .iter()
        .position(|exchange| is_witness_search_of(&exchange.call.call, name))
        .ok_or("no witness search after the deletion")?;
    let witness = match search_reply(Some(after[at])) {
        Some((unlocked, 0)) if unlocked.is_empty() => return Ok(()),
        Some((unlocked, 0)) if unlocked.len() == 1 => unlocked[0].clone(),
        _ => return Err("a witness search that does not decode to none or one unlocked witness"),
    };
    let delete = after[at + 1..]
        .iter()
        .find(|exchange| exchange.call.call == Call::Delete && exchange.call.path == witness)
        .ok_or("a listed witness without its Delete")?;
    if deleted_without_prompt(delete) {
        Ok(())
    } else {
        Err("a Delete of the witness not answered /")
    }
}
