// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of one pull: which had a try, which are of no use for the object, and which gives
//! the manifest. All are asked at the same time, so none can keep the pull from another one. The
//! rules are those of a download (ADR 0009 section 2.9), and a node counts once over both.

use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
};

use libp2p::{
    PeerId,
    futures::{StreamExt as _, stream::FuturesUnordered},
};
use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_net::{
    blocks::{AnswerTimeouts, AskError, BlockSource, DownloadSettings, ask_manifest},
    bulk::OpenFailure,
};
use pigeon_proto::object_manifest::ObjectRoot;
use tokio::time::{sleep, timeout};

/// How the nodes of a pull did so far.
#[derive(Default)]
pub(super) struct Tries {
    asked: Mutex<HashSet<PeerId>>,
    out: Mutex<HashSet<PeerId>>,
}

/// One way to a node, which counts the node once it had a try.
pub(super) struct Counted<'a, R> {
    way: &'a R,
    asked: &'a Mutex<HashSet<PeerId>>,
}

impl<R: BlockSource> BlockSource for Counted<'_, R> {
    type Stream = R::Stream;

    fn peer(&self) -> PeerId {
        self.way.peer()
    }

    fn streams(&self) -> usize {
        self.way.streams()
    }

    async fn open(&self) -> Result<R::Stream, OpenFailure> {
        let opened = self.way.open().await;
        // Nothing was sent to the node in these two cases.
        let is_refused_here = matches!(
            opened,
            Err(OpenFailure::Relayed | OpenFailure::ConnectionFull)
        );
        if !is_refused_here {
            insert(self.asked, self.peer());
        }
        opened
    }
}

fn insert(peers: &Mutex<HashSet<PeerId>>, peer: PeerId) {
    let mut peers = peers.lock().unwrap_or_else(PoisonError::into_inner);
    peers.insert(peer);
}

/// What came of asking one node for the manifest.
enum Answer {
    Manifest(VerifiedManifest),
    /// It has not this object, or it breaks the protocol.
    OfNoUse,
    /// No connection leads to it. The pull dials it again for the blocks.
    NoWay,
    /// It may have it at another time.
    NotNow,
}

impl Tries {
    /// The nodes that had a try.
    pub(super) fn holders_asked(&self) -> usize {
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.len()
    }

    /// The ways of `nodes` that are still of use.
    pub(super) fn ways<'a, R: BlockSource>(&'a self, nodes: &'a [R]) -> Vec<Counted<'a, R>> {
        let out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let of_use = nodes.iter().filter(|way| !out.contains(&way.peer()));
        of_use
            .map(|way| Counted {
                way,
                asked: &self.asked,
            })
            .collect()
    }

    /// Asks all `nodes` at the same time for the manifest of `root`, each over its first way. The
    /// first one that gives it wins, and the streams to the others are dropped. `None` when no
    /// node does within its tries and the time of `limits`.
    pub(super) async fn manifest<R: BlockSource>(
        &self,
        root: &ObjectRoot,
        nodes: &[R],
        limits: &DownloadSettings,
    ) -> Option<VerifiedManifest> {
        let mut ways = self.ways(nodes);
        let mut seen = HashSet::new();
        ways.retain(|way| seen.insert(way.peer()));
        let asked = ways.iter().map(|way| self.ask_node(way, root, limits));
        let mut asked: FuturesUnordered<_> = asked.collect();
        let first = async {
            while let Some(answer) = asked.next().await {
                if answer.is_some() {
                    return answer;
                }
            }
            None
        };
        timeout(limits.give_up_after, first).await.ok().flatten()
    }

    /// Asks one node until it gives the manifest or its tries are used up.
    async fn ask_node<R: BlockSource>(
        &self,
        way: &R,
        root: &ObjectRoot,
        limits: &DownloadSettings,
    ) -> Option<VerifiedManifest> {
        for round in 0..limits.retry_limit {
            if round > 0 {
                sleep(limits.retry_pause).await;
            }
            match ask(way, root, &limits.timeouts).await {
                Answer::Manifest(manifest) => return Some(manifest),
                Answer::OfNoUse => {
                    insert(&self.out, way.peer());
                    return None;
                }
                Answer::NoWay => return None,
                Answer::NotNow => {}
            }
        }
        None
    }
}

async fn ask<R: BlockSource>(way: &R, root: &ObjectRoot, timeouts: &AnswerTimeouts) -> Answer {
    let mut stream = match way.open().await {
        Ok(stream) => stream,
        Err(OpenFailure::Unsupported) => return Answer::OfNoUse,
        Err(OpenFailure::Relayed) => return Answer::NoWay,
        Err(OpenFailure::ConnectionFull | OpenFailure::TimedOut | OpenFailure::Failed) => {
            return Answer::NotNow;
        }
    };
    match ask_manifest(&mut stream, root, timeouts).await {
        Ok(bytes) => VerifiedManifest::open(root, &bytes).map_or(Answer::OfNoUse, Answer::Manifest),
        Err(AskError::Unavailable | AskError::Fault(_)) => Answer::OfNoUse,
        Err(
            AskError::Busy { .. }
            | AskError::TimedOut
            | AskError::Interrupted(_)
            | AskError::Range(_),
        ) => Answer::NotNow,
    }
}

#[cfg(test)]
mod tests;
