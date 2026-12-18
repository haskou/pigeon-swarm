// SPDX-License-Identifier: AGPL-3.0-only
//! The twins of the `fetched_answers_*`, `reply_seal_*`, `refused_reply_seal_*`
//! and `reply_confirmation_*` cases of `ui/boundary` (ADR 0025 section 9.7):
//! with the directory charter a set of answers is made and read by its count,
//! its account and how the rotation ended; the decision of the linking reply
//! runs on it; the confirmation it returns seals the confirmed reply once, by
//! value; the refused reply is sealed from its padded plaintext alone.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::session::linking::REFUSED_REPLY_BODY;
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::responder::BoundProvisioning;
use pigeon_crypto::session::send_ready::{R3Outcome, SendReadyConfirmation};
use pigeon_directory_charter::DirectoryCharter;

fn every_answer(
    account_id: &AccountId,
    lists: Vec<FetchedDeviceList>,
) -> Result<FetchedAnswers, RecordError> {
    FetchedAnswers::from_node(
        account_id,
        lists,
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    )
}

fn reads(answers: &FetchedAnswers) -> (usize, bool, AskedNodes, &AccountId) {
    (
        answers.len(),
        answers.is_empty(),
        answers.asked(),
        answers.account_id(),
    )
}

fn decides(
    bound: &BoundProvisioning,
    answers: &FetchedAnswers,
    carried_bytes: &[u8],
    keys: &AccountKeys,
) -> Result<R3Outcome, RecordError> {
    bound.decide_reply(answers, carried_bytes, keys)
}

fn seals_once(
    bound: &mut BoundProvisioning,
    confirmation: SendReadyConfirmation,
    reply: &SecretPayload,
) -> Result<Vec<u8>, ProvisioningError> {
    bound.seal_confirmed_reply(confirmation, reply)
}

fn refuses(
    bound: &mut BoundProvisioning,
    padded_refusal: &SecretPayload,
) -> Result<Vec<u8>, ProvisioningError> {
    bound.seal_refused_reply(padded_refusal)
}

const BODY: [u8; 2] = REFUSED_REPLY_BODY;

fn main() {
    let _ = every_answer;
    let _ = reads;
    let _ = decides;
    let _ = seals_once;
    let _ = refuses;
    let _ = BODY;
}
