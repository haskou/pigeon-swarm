// SPDX-License-Identifier: AGPL-3.0-only
//! `StepFour` holds the handle, not a core account (E0308). The probe names a
//! core account on purpose.
use pigeon_core::account::Account;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_sdk::{
    Profile, VerifiedOwnList, directory::DirectoryClient, linking::StepFour, port::DirectoryNode,
};

fn probe<'step, N: DirectoryNode>(
    directory: &'step mut DirectoryClient<N>,
    profile: &'step Profile,
    account: &'step Account,
    identity_doc: &'step VerifiedIdentityDoc,
    identity_doc_bytes: &'step [u8],
    held_device_list: &'step VerifiedOwnList,
) -> StepFour<'step, N> {
    StepFour {
        directory,
        profile,
        account,
        identity_doc,
        identity_doc_bytes,
        held_device_list,
    }
}

fn main() {}
