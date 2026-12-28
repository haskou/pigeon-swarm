// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's `pigeon-node network-member` commands: `add`, `remove` and `list` (ADR 0038
//! section 2.2).
//!
//! They read no key file, so they take no lock and run beside a serving node: `SQLite`
//! orders the writes, and the node looks for the changes every second (ADR 0039 section
//! 2.3). None makes a file: the first start with a private network makes its stores.

use std::{io, path::PathBuf};

use pigeon_crypto::hex;
use pigeon_platform::data_dir::{self, DataDirError};
use pigeon_proto::{
    identity_records::{ACCOUNT_ID_BYTES, DeviceList, NetworkId, Signed},
    member_file::MemberRecords,
};

use crate::{
    config::{Config, PrivateNetworksError},
    directory::{DirectoryOpenError, open_member_register},
    networks::{FolderError, existing_records},
    records::{MemberError, MemberRegister},
};

mod member_file;

pub use member_file::MemberFileError;

/// What the owner asked of the members of one private network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCommand {
    /// The private network.
    pub network: NetworkId,
    /// What to do.
    pub action: MemberAction,
}

/// What to do with the members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberAction {
    /// Add the account of a file, or give a member later records.
    Add {
        /// The file with the signed identity document and device list.
        file: PathBuf,
    },
    /// Remove an account and every record it has in the network.
    Remove {
        /// The account.
        account_id: [u8; ACCOUNT_ID_BYTES],
    },
    /// Show every account that holds a place.
    List,
}

/// Why a command did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum MemberCliError {
    /// `--network` names no private network of the node.
    #[error("the network of the command is refused")]
    Network(#[from] PrivateNetworksError),
    /// The data directory is refused or missing.
    #[error("the data directory is refused")]
    DataDir(#[from] DataDirError),
    /// The stores of the network are missing or refused.
    #[error("cannot use the records of the private network, which its first start makes")]
    Files(#[from] FolderError),
    /// The records of the network could not be opened.
    #[error("cannot open the members of the network")]
    Open(#[from] DirectoryOpenError),
    /// The file of the account is refused.
    #[error("the file of the account is refused")]
    MemberFile(#[from] MemberFileError),
    /// The account is refused, or the records failed.
    #[error("{}", refusal_of(.0))]
    Member(#[from] MemberError),
    /// The members could not be read for the answer. The account was added.
    #[error("the account was added, but its active devices cannot be shown")]
    AddedNotRead(#[source] MemberError),
    /// The answer could not be written. A change was made.
    #[error("cannot write the answer")]
    Output(#[source] io::Error),
}

const fn refusal_of(error: &MemberError) -> &'static str {
    match error {
        MemberError::RevocationsTaken(_) | MemberError::ListTaken(_) => "the account was refused",
        _ => "nothing was changed",
    }
}

/// Runs `command` on the data directory of `config`, writing the answer to `out`.
///
/// # Errors
/// [`MemberCliError`]: the network is not one of the node, its files are missing or
/// refused, the file of the account or the account is refused, or the output fails.
pub fn run(
    command: &MemberCommand,
    config: &Config,
    out: &mut dyn io::Write,
) -> Result<(), MemberCliError> {
    let network = config.commanded_network(&command.network)?;
    let directory = data_dir::check(&config.data_dir)?;
    let path = existing_records(directory.path(), &network)?;
    let members = open_member_register(config, &path, &network)?;
    match &command.action {
        MemberAction::Add { file } => {
            let file = member_file::read(file)?;
            let records = MemberRecords::from_file(&file).map_err(MemberFileError::from)?;
            // Read before the change: the numbers let the owner tell an older list, whose
            // signature is as good as that of the newest.
            let version = Signed::<DeviceList>::decode(records.device_list)
                .map_err(|error| MemberError::DeviceList(error.into()))?
                .fields
                .version;
            let account_id = members.add(records.identity_doc, records.device_list)?;
            let active =
                active_devices(&members, &account_id).map_err(MemberCliError::AddedNotRead)?;
            writeln!(
                out,
                "added {}\ndevice-list-version {version}\nactive-devices {active}",
                hex::encode(&account_id)
            )
            .map_err(MemberCliError::Output)
        }
        MemberAction::Remove { account_id } => {
            members.remove(account_id)?;
            writeln!(out, "removed {}", hex::encode(account_id)).map_err(MemberCliError::Output)
        }
        MemberAction::List => {
            for member in members.list()? {
                let listed = if member.lists_network { "yes" } else { "no" };
                writeln!(
                    out,
                    "{} lists_network {listed} active_devices {}",
                    hex::encode(&member.account_id),
                    member.active_devices
                )
                .map_err(MemberCliError::Output)?;
            }
            Ok(())
        }
    }
}

/// How many devices of the member `account_id` are active in the network. The register checked the
/// signatures when it took the list, so none is checked here.
fn active_devices(
    members: &MemberRegister,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<usize, MemberError> {
    members
        .list()?
        .into_iter()
        .find(|member| member.account_id == *account_id)
        .map(|member| member.active_devices)
        .ok_or(MemberError::UnknownAccount)
}

#[cfg(test)]
mod tests;
