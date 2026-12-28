// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of the pulls. A pull names its row by the turn, so it never changes the row of a
//! later order of the same object, also when the owner removed the first one meanwhile.

use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_platform::key_files::NodeInstanceName;
use pigeon_proto::{
    block_protocol::ObjectUnavailable,
    object_manifest::{ObjectManifest, ObjectRoot},
};
use rusqlite::{OptionalExtension as _, params, types::Type};

use super::{ObjectRows, byte_count};
use crate::{
    config::parse_peer_addr,
    objects::{
        MAX_WAITING_PULLS, ObjectStoreError, PullFailure, PullOrder, PullPeers, PullState, StoreCap,
    },
};

/// The row that a pull works on.
pub(in crate::objects) struct Claimed {
    /// What names the row from now on.
    pub(in crate::objects) turn: i64,
    /// The manifest that an earlier run got. Whoever uses it checks it against the root.
    pub(in crate::objects) manifest: Option<Vec<u8>>,
}

/// Whether the object of a pull fits under the cap.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::objects) enum Reserved<T> {
    /// Its bytes count from now on, and these are its files.
    Fits(T),
    /// It does not fit, and nothing changed.
    OverCap {
        /// What the cap leaves beside every other object.
        free: u64,
    },
    /// The owner removed the order.
    Gone,
}

fn unreadable(
    column: usize,
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, Type::Text, error.into())
}

/// The addresses of an order, one on each line.
fn peers_text(peers: &PullPeers) -> String {
    let addresses = peers.as_slice().iter().map(|peer| peer.addr.to_string());
    addresses.collect::<Vec<_>>().join("\n")
}

fn peers_of(text: &str) -> Result<PullPeers, Box<dyn std::error::Error + Send + Sync>> {
    let peers = text
        .lines()
        .map(parse_peer_addr)
        .collect::<Result<_, _>>()?;
    Ok(PullPeers::new(peers)?)
}

/// Why a pull failed, as its row says it. The object is the one of the row.
fn reason_text(failure: &PullFailure) -> String {
    match failure {
        PullFailure::Unavailable(end) => format!("unavailable {}", end.holders_asked),
        PullFailure::OverCap { needed, free } => format!("over-cap {needed} {free}"),
        PullFailure::TooLong => "too-long".to_owned(),
        PullFailure::Disk => "disk".to_owned(),
    }
}

fn reason_of(text: &str, object: ObjectRoot) -> Option<PullFailure> {
    Some(match text.split(' ').collect::<Vec<_>>()[..] {
        ["unavailable", asked] => PullFailure::Unavailable(ObjectUnavailable {
            object,
            holders_asked: asked.parse().ok()?,
        }),
        ["over-cap", needed, free] => PullFailure::OverCap {
            needed: needed.parse().ok()?,
            free: free.parse().ok()?,
        },
        ["too-long"] => PullFailure::TooLong,
        ["disk"] => PullFailure::Disk,
        _ => return None,
    })
}

impl ObjectRows {
    /// Writes `order` behind every row that is there. An order that waits takes the new
    /// addresses at its place, and an object that is held or on its way needs no order. `false`,
    /// and no change, when too many orders wait.
    pub(in crate::objects) fn order(&self, order: &PullOrder) -> Result<bool, ObjectStoreError> {
        let transaction = self.begin()?;
        let (network, root) = (order.network.as_str(), order.root.as_bytes());
        let peers = peers_text(&order.peers);
        let kept: Option<(String, Option<Vec<u8>>, i64)> = transaction
            .query_row(
                "SELECT state, manifest, stored_bytes FROM objects
                 WHERE network = ?1 AND root = ?2",
                params![network, root],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (manifest, stored_bytes) = match kept {
            Some((state, manifest, stored_bytes)) if state == "failed" => (manifest, stored_bytes),
            Some(_) => {
                transaction.execute(
                    "UPDATE objects SET peers = ?3
                     WHERE network = ?1 AND root = ?2 AND state = 'ordered'",
                    params![network, root, peers],
                )?;
                transaction.commit()?;
                return Ok(true);
            }
            None => (None, 0),
        };
        let waiting: u32 = transaction.query_row(
            "SELECT count(*) FROM objects WHERE state = 'ordered'",
            [],
            |row| row.get(0),
        )?;
        if waiting as usize >= MAX_WAITING_PULLS {
            return Ok(false);
        }
        transaction.execute(
            "INSERT OR REPLACE INTO objects (network, root, state, manifest, stored_bytes, peers)
             VALUES (?1, ?2, 'ordered', ?3, ?4, ?5)",
            params![network, root, manifest, stored_bytes, peers],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Where the object `root` of `network` stands. An import that is about to hold it counts as
    /// on its way.
    pub(in crate::objects) fn pull_state(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
    ) -> Result<Option<PullState>, ObjectStoreError> {
        let state = self.connection.query_row(
            "SELECT state, manifest, reason FROM objects WHERE network = ?1 AND root = ?2",
            params![network.as_str(), root.as_bytes()],
            |row| {
                Ok(match row.get_ref(0)?.as_str()? {
                    "ordered" => PullState::Ordered,
                    "held" => {
                        let manifest = ObjectManifest::decode(&row.get::<_, Vec<u8>>(1)?);
                        let manifest = manifest.map_err(|refused| unreadable(1, refused))?;
                        PullState::Held {
                            object_len: manifest.object_len(),
                        }
                    }
                    "failed" => {
                        let reason = reason_of(row.get_ref(2)?.as_str()?, *root);
                        PullState::Failed(reason.ok_or_else(|| unreadable(2, "no such reason"))?)
                    }
                    _ => PullState::Pulling,
                })
            },
        );
        Ok(state.optional()?)
    }

    /// The pull that a stop of the node cut off, or the order with the first turn.
    pub(in crate::objects) fn next_pull(&self) -> Result<Option<PullOrder>, ObjectStoreError> {
        let order = self.connection.query_row(
            "SELECT network, root, peers FROM objects WHERE state IN ('pulling', 'ordered')
             ORDER BY state = 'ordered', turn LIMIT 1",
            [],
            |row| {
                let network = NodeInstanceName::new(row.get_ref(0)?.as_str()?);
                let peers = peers_of(row.get_ref(2)?.as_str()?);
                Ok(PullOrder {
                    network: network.map_err(|refused| unreadable(0, refused))?,
                    root: ObjectRoot::new(row.get(1)?),
                    peers: peers.map_err(|refused| unreadable(2, refused))?,
                })
            },
        );
        Ok(order.optional()?)
    }

    /// The row of `order`, unless it is gone, changed or done.
    pub(in crate::objects) fn claim(
        &self,
        order: &PullOrder,
    ) -> Result<Option<Claimed>, ObjectStoreError> {
        let claimed = self.connection.query_row(
            "SELECT turn, manifest FROM objects WHERE network = ?1 AND root = ?2 AND peers = ?3",
            params![
                order.network.as_str(),
                order.root.as_bytes(),
                peers_text(&order.peers)
            ],
            |row| {
                Ok(Claimed {
                    turn: row.get(0)?,
                    manifest: row.get(1)?,
                })
            },
        );
        Ok(claimed.optional()?)
    }

    /// Whether the row of `turn` is there, in any state.
    pub(in crate::objects) fn has_turn(&self, turn: i64) -> Result<bool, ObjectStoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM objects WHERE turn = ?1)",
            [turn],
            |row| row.get(0),
        )?)
    }

    /// Writes the manifest and the `needed` bytes of its object into the row of `turn`, when they
    /// fit under `cap` beside every other row, and makes the files with `make_files` in the same
    /// transaction. So a removal comes before both or after both, and leaves no file behind. The
    /// bytes that the row has already count once.
    pub(in crate::objects) fn reserve_pull<T>(
        &self,
        turn: i64,
        manifest: &VerifiedManifest,
        needed: u64,
        cap: StoreCap,
        make_files: impl FnOnce() -> Result<T, ObjectStoreError>,
    ) -> Result<Reserved<T>, ObjectStoreError> {
        let transaction = self.begin()?;
        let own = transaction
            .query_row(
                "SELECT stored_bytes FROM objects WHERE turn = ?1",
                [turn],
                |row| byte_count(row, 0),
            )
            .optional()?;
        let Some(own) = own else {
            return Ok(Reserved::Gone);
        };
        let beside = self.used_bytes()?.saturating_sub(own);
        let free = cap.bytes().saturating_sub(beside);
        if needed > free {
            return Ok(Reserved::OverCap { free });
        }
        // At most the largest cap, 2^60, so the sign stays.
        transaction.execute(
            "UPDATE objects SET state = 'pulling', manifest = ?2, stored_bytes = ?3
             WHERE turn = ?1",
            params![turn, manifest.manifest().encode(), needed.cast_signed()],
        )?;
        let files = make_files()?;
        transaction.commit()?;
        Ok(Reserved::Fits(files))
    }

    /// The object of the pull `turn` is whole on the disk. `false` when the row is gone.
    pub(in crate::objects) fn hold_pull(&self, turn: i64) -> Result<bool, ObjectStoreError> {
        let rows = self.connection.execute(
            "UPDATE objects SET state = 'held', peers = NULL WHERE turn = ?1",
            [turn],
        )?;
        Ok(rows > 0)
    }

    /// The pull `turn` ended with `failure`. Its files stay, and their bytes count. `false` when
    /// the row is gone.
    pub(in crate::objects) fn fail_pull(
        &self,
        turn: i64,
        failure: &PullFailure,
    ) -> Result<bool, ObjectStoreError> {
        let rows = self.connection.execute(
            "UPDATE objects SET state = 'failed', peers = NULL, reason = ?2 WHERE turn = ?1",
            params![turn, reason_text(failure)],
        )?;
        Ok(rows > 0)
    }

    /// As [`Self::fail_pull`] for a pull that keeps nothing: `delete_files` runs in the same
    /// transaction, so its bytes are free only when the files are gone.
    pub(in crate::objects) fn fail_empty_pull(
        &self,
        turn: i64,
        failure: &PullFailure,
        delete_files: impl FnOnce() -> Result<(), ObjectStoreError>,
    ) -> Result<bool, ObjectStoreError> {
        let transaction = self.begin()?;
        let rows = transaction.execute(
            "UPDATE objects SET state = 'failed', manifest = NULL, stored_bytes = 0,
             peers = NULL, reason = ?2 WHERE turn = ?1",
            params![turn, reason_text(failure)],
        )?;
        if rows == 0 {
            return Ok(false);
        }
        delete_files()?;
        transaction.commit()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
