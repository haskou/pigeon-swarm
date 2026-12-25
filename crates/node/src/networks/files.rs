// SPDX-License-Identifier: AGPL-3.0-only
//! The folder of one set of stores (ADR 0038 sections 2.4 and 2.5).
//!
//! A folder that is not there is made whole or not at all: its files are made in
//! a folder beside it, synced to the disk and then renamed. A folder that is there
//! is read before any store opens it: a missing file is never made new, because a
//! new file would forget the version floors, the revoked keys and the confirmed
//! messages.

use std::{
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use pigeon_platform::data_dir::{self, DataDirError};
use rusqlite::{Connection, OpenFlags, config::DbConfig};

use crate::{
    directory::DIRECTORY_DB_FILE,
    intro::{IntroStore, IntroStoreError, wiring::INTRO_DB_FILE},
    records::{self, RecordStoreError},
    store::{self, MAILBOX_DB_FILE, SqliteMailboxStore, StoreError, StoreLimits},
};

/// The folder of the sets, in the data directory.
pub const NETWORKS_FOLDER: &str = "networks";

/// The folder of the empty set, in [`NETWORKS_FOLDER`]. No instance name is equal
/// to it: those are 64 hexadecimal digits.
pub const EMPTY_SET_FOLDER: &str = "none";

/// Why the folder of a set cannot be used. Each variant that is about a file names
/// its path.
#[derive(Debug, thiserror::Error)]
pub enum FolderError {
    /// The folder is refused: a link, or open to other users.
    #[error("the folder of the stores is refused")]
    Folder(#[from] DataDirError),
    /// The folder could not be made, synced or renamed.
    #[error("cannot make the folder {}", .path.display())]
    Make {
        /// The folder.
        path: PathBuf,
        /// What failed.
        #[source]
        reason: io::Error,
    },
    /// A file is missing, or is not a file.
    #[error("{} is missing or is not a file", .path.display())]
    Missing {
        /// The file.
        path: PathBuf,
    },
    /// A file cannot be read.
    #[error("cannot read {}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// What failed.
        #[source]
        reason: io::Error,
    },
    /// A file does not begin like a database.
    #[error("{} is not a database", .path.display())]
    NotADatabase {
        /// The file.
        path: PathBuf,
    },
    /// A file is not a database this node can read whole.
    #[error("{} cannot be read as a database", .path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What `SQLite` said.
        #[source]
        reason: rusqlite::Error,
    },
    /// The integrity check of `SQLite` found a fault.
    #[error("{} is damaged", .path.display())]
    Damaged {
        /// The file.
        path: PathBuf,
    },
    /// The tables are not those of this node.
    #[error("{} has other tables than this node writes", .path.display())]
    OtherSchema {
        /// The file.
        path: PathBuf,
    },
    /// A table of the empty set holds a row.
    #[error("{} holds a row and must be empty", .path.display())]
    NotEmpty {
        /// The file.
        path: PathBuf,
    },
    /// The tables of the directory records could not be made.
    #[error("cannot make the directory records")]
    Records(#[from] RecordStoreError),
    /// The tables of the mailboxes could not be made.
    #[error("cannot make the mailbox database")]
    Mailboxes(#[from] StoreError),
    /// The tables of the intro queues could not be made.
    #[error("cannot make the intro queues")]
    Intro(#[from] IntroStoreError),
}

/// Each file of a set, with its empty tables in memory.
pub(super) struct FreshTables([(&'static str, Connection); 3]);

impl FreshTables {
    /// The tables this node writes into a new file.
    pub(super) fn make() -> Result<Self, FolderError> {
        Ok(Self([
            (DIRECTORY_DB_FILE, records::empty_tables()?),
            (MAILBOX_DB_FILE, store::empty_tables()?),
            (INTRO_DB_FILE, IntroStore::empty_tables()?),
        ]))
    }

    /// The folder `name` in `root`, with every file read and found whole, or made
    /// new when there is no such folder. `limits` are those of the mailboxes.
    pub(super) fn folder(
        &self,
        root: &Path,
        name: &str,
        limits: StoreLimits,
    ) -> Result<PathBuf, FolderError> {
        let folder = root.join(name);
        match fs::symlink_metadata(&folder) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                make(root, name, &folder, limits)?;
                tracing::info!(
                    network = name,
                    "new and empty stores were made for a network"
                );
            }
            Ok(_) | Err(_) => self.check(&folder)?,
        }
        Ok(folder)
    }

    fn check(&self, folder: &Path) -> Result<(), FolderError> {
        data_dir::check(folder)?;
        // Every file is there before the first one is opened.
        for (file, _) in &self.0 {
            let path = folder.join(file);
            if !fs::symlink_metadata(&path).is_ok_and(|found| found.is_file()) {
                return Err(FolderError::Missing { path });
            }
        }
        for (file, fresh) in &self.0 {
            check_file(&folder.join(file), fresh)?;
        }
        Ok(())
    }

    /// Refuses a folder with a table that holds more rows than a new one.
    pub(super) fn require_empty(&self, folder: &Path) -> Result<(), FolderError> {
        for (file, fresh) in &self.0 {
            let path = folder.join(file);
            let found = open(&path).and_then(|found| Ok(rows(&found)? > rows(fresh)?));
            match found {
                Ok(false) => {}
                Ok(true) => return Err(FolderError::NotEmpty { path }),
                Err(reason) => return Err(FolderError::Unreadable { path, reason }),
            }
        }
        Ok(())
    }
}

/// The folder of the sets in the data directory `data`, made when it is not there.
///
/// Its entry in `data` is on the disk before this returns, so before a set is made in it.
/// Else a power cut could take the folder away, and the next start would make every set
/// new, without its version floors, its revoked keys and its confirmed messages.
pub(super) fn root(data: &Path) -> Result<PathBuf, FolderError> {
    let path = data.join(NETWORKS_FOLDER);
    data_dir::prepare(&path)?;
    match sync(data) {
        Ok(()) => Ok(path),
        Err(reason) => Err(FolderError::Make { path, reason }),
    }
}

/// Makes `folder` with three new files, whole or not at all.
fn make(root: &Path, name: &str, folder: &Path, limits: StoreLimits) -> Result<(), FolderError> {
    let staging = root.join(format!(".new-{name}"));
    let failed = |reason| FolderError::Make {
        path: folder.to_owned(),
        reason,
    };
    // A start that ended half way left it: it was never a set.
    match fs::remove_dir_all(&staging) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(failed(error)),
        Ok(()) | Err(_) => {}
    }
    data_dir::prepare(&staging)?;
    records::make_database(&staging.join(DIRECTORY_DB_FILE))?;
    drop(SqliteMailboxStore::open(
        &staging.join(MAILBOX_DB_FILE),
        limits,
    )?);
    drop(IntroStore::open(&staging.join(INTRO_DB_FILE))?);
    // The log beside a database holds rows too.
    for file in fs::read_dir(&staging).map_err(failed)? {
        file.and_then(|file| sync(&file.path())).map_err(failed)?;
    }
    sync(&staging).map_err(failed)?;
    fs::rename(&staging, folder).map_err(failed)?;
    sync(root).map_err(failed)
}

/// Writes a file or the entries of a folder to the disk.
fn sync(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

/// Opens a file that is there. It never makes one, and it writes only what
/// `SQLite` needs to finish a write that a stopped node left half way.
fn open(path: &Path) -> rusqlite::Result<Connection> {
    let database = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX),
    )?;
    // The files of a set that turns out to be damaged stay as they were found.
    database.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    Ok(database)
}

/// The first bytes of every database file.
const DATABASE_MAGIC: &[u8] = b"SQLite format 3\0";

/// Whether the file begins like a database. It is asked before `SQLite` opens the
/// file: beside an empty one, `SQLite` would delete the log that may hold its rows.
fn begins_like_a_database(path: &Path) -> io::Result<bool> {
    let mut first = Vec::new();
    let head = u64::try_from(DATABASE_MAGIC.len()).unwrap_or(u64::MAX);
    fs::File::open(path)?.take(head).read_to_end(&mut first)?;
    Ok(first == DATABASE_MAGIC)
}

fn check_file(path: &Path, fresh: &Connection) -> Result<(), FolderError> {
    match begins_like_a_database(path) {
        Ok(true) => {}
        Ok(false) => {
            return Err(FolderError::NotADatabase {
                path: path.to_owned(),
            });
        }
        Err(reason) => {
            return Err(FolderError::Read {
                path: path.to_owned(),
                reason,
            });
        }
    }
    let read = || {
        let found = open(path)?;
        let whole: String = found.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        Ok((whole == "ok", tables(&found)? == tables(fresh)?))
    };
    match read() {
        Ok((true, true)) => Ok(()),
        Ok((true, false)) => Err(FolderError::OtherSchema {
            path: path.to_owned(),
        }),
        Ok((false, _)) => Err(FolderError::Damaged {
            path: path.to_owned(),
        }),
        Err(reason) => Err(FolderError::Unreadable {
            path: path.to_owned(),
            reason,
        }),
    }
}

/// The schema number and the text of every table, index and trigger.
type Tables = (i64, Vec<(String, Option<String>)>);

fn tables(database: &Connection) -> rusqlite::Result<Tables> {
    let number = database.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let objects = database
        .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok((number, objects))
}

/// How many rows the tables hold together. The tables that `SQLite` keeps for
/// itself do not count.
fn rows(database: &Connection) -> rusqlite::Result<i64> {
    let mut names = database.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_'",
    )?;
    let names = names.query_map([], |row| row.get::<_, String>(0))?;
    let mut held = 0;
    for name in names {
        // A name from the schema this node wrote, which `check_file` compared.
        let count = format!("SELECT count(*) FROM \"{}\"", name?);
        held += database.query_row(&count, [], |row| row.get::<_, i64>(0))?;
    }
    Ok(held)
}

#[cfg(test)]
mod tests;
