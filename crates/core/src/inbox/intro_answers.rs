// SPDX-License-Identifier: AGPL-3.0-only
//! Bound B1 of the grant-only answer to an accepted correspondent's message
//! from the intro queue (spec section 4.5.5, way 2, third bullet; section 4.5.8,
//! "A contact that lost its grant"; state-table row W10).
//!
//! At most one answer per [`AnswerKey`] (sender device, network, own
//! registration version) per open of the profile, in memory only. [`IntroAnswers`]
//! hands out one [`AnswerTurn`] per key at a time: a key that is spent, or whose
//! answer is running on another receiver, has no turn. A key is spent once a node
//! stored the answer or the device is written down as still to be told (ADR 0021
//! section 2.7.1). Without the bound two devices whose grants both fail would
//! answer each other forever.
//!
//! The sender address is the caller's type `S`: the set only compares it, and
//! this crate reaches no store.

use std::{collections::HashSet, hash::Hash, sync::Mutex};

use pigeon_proto::identity_records::NetworkId;

/// The key of bound B1: one answer per sender device, network and own
/// registration version.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AnswerKey<S> {
    sender: S,
    network: NetworkId,
    version: u64,
}

impl<S> AnswerKey<S> {
    /// The key of the answer to `sender` in `network`, at the version of the own
    /// mailbox registration there that the caller read from its store now.
    #[must_use]
    pub const fn new(sender: S, network: NetworkId, version: u64) -> Self {
        Self {
            sender,
            network,
            version,
        }
    }
}

/// Bound B1 for one open of the profile, in memory only and empty at every
/// open: held by the profile, so a second receiver of the same open shares it.
/// No `Debug`, `Clone` or `Serialize`: it names correspondents.
pub struct IntroAnswers<S>(Mutex<Keys<S>>);

/// An empty set, whatever `S` is: a derive would ask `S: Default`.
impl<S> Default for IntroAnswers<S> {
    fn default() -> Self {
        Self(Mutex::new(Keys {
            stored: HashSet::new(),
            running: HashSet::new(),
        }))
    }
}

/// What [`IntroAnswers`] keeps, behind one lock.
struct Keys<S> {
    /// The keys that are spent: a node stored the answer, or the device is written down for the
    /// fan-out.
    stored: HashSet<AnswerKey<S>>,
    /// The keys an answer is running for.
    running: HashSet<AnswerKey<S>>,
}

/// The right to answer one key, taken by [`IntroAnswers::begin`]. Dropped
/// without [`AnswerTurn::stored`] (the answer went out nowhere and the device was
/// not written down, or a poll that was dropped), it leaves the key unmarked.
pub struct AnswerTurn<'answers, S: Clone + Eq + Hash> {
    answers: &'answers IntroAnswers<S>,
    key: AnswerKey<S>,
}

impl<S: Clone + Eq + Hash> IntroAnswers<S> {
    /// The turn of `key`, or `None` when it was answered in this open or an
    /// answer for it is running. A poisoned lock reads as answered: no answer.
    #[must_use]
    pub fn begin(&self, key: AnswerKey<S>) -> Option<AnswerTurn<'_, S>> {
        let mut keys = self.0.lock().ok()?;
        if keys.stored.contains(&key) || !keys.running.insert(key.clone()) {
            return None;
        }
        Some(AnswerTurn { answers: self, key })
    }
}

impl<S> IntroAnswers<S> {
    /// Forgets every stored key whose sender `is_of_account` says belongs to a deleted contact, so
    /// the contact added again is answered again in this open. A turn that is running keeps its
    /// key until it ends. A poisoned lock changes nothing: it already gives no turn.
    pub fn forget_senders(&self, is_of_account: impl Fn(&S) -> bool) {
        if let Ok(mut keys) = self.0.lock() {
            keys.stored.retain(|key| !is_of_account(&key.sender));
        }
    }
}

impl<S: Clone + Eq + Hash> AnswerTurn<'_, S> {
    /// A node stored the answer, or the device is written down for the fan-out: the key is spent
    /// for the rest of the open.
    pub fn stored(self) {
        if let Ok(mut keys) = self.answers.0.lock() {
            keys.stored.insert(self.key.clone());
        }
    }
}

impl<S: Clone + Eq + Hash> Drop for AnswerTurn<'_, S> {
    fn drop(&mut self) {
        if let Ok(mut keys) = self.answers.0.lock() {
            keys.running.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Bound B1 alone: the keys, the running turn and the mark.

    use pigeon_proto::identity_records::NetworkId;

    use super::{AnswerKey, IntroAnswers};

    /// The sender of these tests: a device number stands for one sender address.
    type Sender = u8;

    fn key(device: Sender, network: &[u8], version: u64) -> AnswerKey<Sender> {
        AnswerKey::new(device, NetworkId::new(network.to_vec()).unwrap(), version)
    }

    #[test]
    fn a_stored_answer_marks_its_key_for_the_rest_of_the_open() {
        let answers = IntroAnswers::default();

        answers.begin(key(1, b"public", 2)).unwrap().stored();

        assert!(answers.begin(key(1, b"public", 2)).is_none());
    }

    #[test]
    fn an_answer_no_node_stored_leaves_its_key_free() {
        let answers = IntroAnswers::default();

        drop(answers.begin(key(1, b"public", 2)).unwrap());

        assert!(answers.begin(key(1, b"public", 2)).is_some());
    }

    #[test]
    fn a_running_answer_holds_its_key_until_it_ends() {
        let answers = IntroAnswers::default();
        let running = answers.begin(key(1, b"public", 2)).unwrap();

        let second = answers.begin(key(1, b"public", 2));

        assert!(second.is_none(), "one answer at a time per key");
        drop(running);
        assert!(answers.begin(key(1, b"public", 2)).is_some());
    }

    #[test]
    fn another_device_network_or_version_is_another_key() {
        let answers = IntroAnswers::default();
        answers.begin(key(1, b"public", 2)).unwrap().stored();

        for other in [
            key(2, b"public", 2),
            key(1, b"private", 2),
            key(1, b"public", 3),
        ] {
            assert!(answers.begin(other).is_some());
        }
    }

    #[test]
    fn a_poisoned_set_gives_no_turn() {
        let answers = IntroAnswers::default();
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = answers.0.lock();
                panic!("a thread that panics with the lock held poisons it");
            });
            assert!(poisoner.join().is_err(), "the thread panicked");
        });

        assert!(answers.begin(key(1, b"public", 2)).is_none());
    }

    #[test]
    fn forgetting_the_senders_of_an_account_frees_their_stored_keys_and_no_other() {
        let answers = IntroAnswers::default();
        for device in [1, 2, 3] {
            answers.begin(key(device, b"public", 2)).unwrap().stored();
        }

        answers.forget_senders(|sender| *sender <= 2);

        assert!(answers.begin(key(1, b"public", 2)).is_some());
        assert!(answers.begin(key(2, b"public", 2)).is_some());
        assert!(
            answers.begin(key(3, b"public", 2)).is_none(),
            "still answered"
        );
    }

    #[test]
    fn forgetting_a_sender_leaves_the_running_turn_of_its_key_running() {
        let answers = IntroAnswers::default();
        let running = answers.begin(key(1, b"public", 2)).unwrap();

        answers.forget_senders(|_| true);

        assert!(answers.begin(key(1, b"public", 2)).is_none());
        drop(running);
        assert!(answers.begin(key(1, b"public", 2)).is_some());
    }
}
