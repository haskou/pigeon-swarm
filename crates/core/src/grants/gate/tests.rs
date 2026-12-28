// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate on real devices and real account ids: one control that keeps
//! per row, one test per check that fails alone with its reason, and the order
//! of the checks (spec section 3.2.1 rows G1, G2, G5, G6, G7 and W10). Devices
//! are made as a verified `DeviceList` names them, under the accounts of the
//! shared seeds of `pigeon-crypto`; no verdict is read from a fake.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    mothers,
    registration_id::RegistrationId,
};

use super::*;
use crate::{
    account::Account,
    registration::{first_records_for_tests, network_ids},
};

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// The account of the seed (A is this device's account, B another one) and the
/// device `device_id` of it under a fresh key, as a verified `DeviceList` names
/// the holder of the id.
fn device_of(seed: &[u8; 64], device_id: u8) -> (AccountId, RemoteDevice) {
    let seed = crate::test_seed::from_provisioning(seed).unwrap();
    let device_id = pigeon_crypto::device::DeviceId::new(device_id).unwrap();
    let account = Account::for_device(seed, device_id, RegistrationId::generate());
    let records = first_records_for_tests(
        &account,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let account_id = account.account_id().unwrap();
    let doc = VerifiedIdentityDoc::verify(&records.identity_doc, &account_id, None, None).unwrap();
    let device = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap();
    (account_id, device)
}

fn own_device(device_id: u8) -> (AccountId, RemoteDevice) {
    device_of(mothers::provisioning_a(), device_id)
}

fn other_device(device_id: u8) -> RemoteDevice {
    device_of(mothers::provisioning_b(), device_id).1
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

/// What a passing grant has: the network `public`, listed and with a mailbox.
struct Passing {
    public: NetworkId,
    other: NetworkId,
    listed: Vec<NetworkId>,
    mailboxes: Vec<NetworkId>,
    /// The networks whose mailbox names a node of this run.
    named: Vec<NetworkId>,
}

impl Passing {
    fn new() -> Self {
        let public = network(b"public");
        Self {
            listed: vec![public.clone()],
            mailboxes: vec![public.clone()],
            named: vec![public.clone()],
            other: network(b"private"),
            public,
        }
    }

    fn networks(&self) -> NetworkFacts<'_> {
        NetworkFacts {
            network: &self.public,
            listed: &self.listed,
            own_mailboxes: &self.mailboxes,
        }
    }

    /// The facts of a grant for `private`, which the sender does not list.
    fn unlisted(&self) -> NetworkFacts<'_> {
        NetworkFacts {
            network: &self.other,
            listed: &self.listed,
            own_mailboxes: &[],
        }
    }

    /// The facts of a grant the sender lists and this device has no mailbox for.
    fn no_mailbox(&self) -> NetworkFacts<'_> {
        NetworkFacts {
            network: &self.public,
            listed: &self.listed,
            own_mailboxes: &[],
        }
    }

    /// The facts of a grant whose network is not listed though a mailbox is there.
    fn not_listed(&self) -> NetworkFacts<'_> {
        NetworkFacts {
            network: &self.other,
            listed: &self.listed,
            own_mailboxes: std::slice::from_ref(&self.other),
        }
    }
}

fn dropped(reason: GrantDrop) -> GrantVerdict {
    GrantVerdict::Drop(reason)
}

fn refused(refusal: GrantRefusal) -> GrantVerdict {
    GrantVerdict::Drop(GrantDrop::Refused(refusal))
}

mod listed_network {
    use super::*;

    #[test]
    fn a_listed_network_is_listed_and_another_is_not() {
        let listed = [network(b"public"), network(b"private")];
        assert!(network_listed(&listed, &network(b"private")));
        assert!(!network_listed(&listed, &network(b"other")));
    }

    #[test]
    fn an_empty_list_lists_no_network() {
        assert!(!network_listed(&[], &network(b"public")));
    }

    #[test]
    fn an_unlisted_network_is_refused_as_not_listed_though_a_mailbox_is_there() {
        let own = [network(b"public")];
        assert_eq!(
            network_refusal(&own, Some(&[network(b"private")]), &network(b"public")),
            Some(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_listed_network_without_an_own_mailbox_is_refused_as_no_own_mailbox() {
        let listed = [network(b"public")];
        assert_eq!(
            network_refusal(&[], Some(&listed), &network(b"public")),
            Some(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn a_listed_network_with_an_own_mailbox_is_not_refused() {
        let both = [network(b"public")];
        assert_eq!(
            network_refusal(&both, Some(&both), &network(b"public")),
            None
        );
    }

    #[test]
    fn unknown_networks_ask_only_for_the_own_mailbox() {
        let own = [network(b"public")];
        assert_eq!(network_refusal(&own, None, &network(b"public")), None);
        assert_eq!(
            network_refusal(&own, None, &network(b"other")),
            Some(GrantRefusal::NoOwnMailbox)
        );
    }
}

mod send_ready {
    use super::*;

    #[test]
    fn a_grant_of_the_held_holder_of_another_account_that_lists_the_network_is_kept() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: Some(&sender),
                networks: facts.networks(),
            }),
            GrantVerdict::Keep
        );
    }

    #[test]
    fn a_sender_of_the_own_account_is_dropped_though_it_is_the_held_holder() {
        let (own, sibling) = own_device(2);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sibling,
                held_holder: Some(&sibling),
                networks: facts.networks(),
            }),
            dropped(GrantDrop::SenderIsThisAccount)
        );
    }

    #[test]
    fn a_sender_the_profile_held_no_holder_for_is_dropped() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: None,
                networks: facts.networks(),
            }),
            dropped(GrantDrop::SenderNotHeldHolder)
        );
    }

    #[test]
    fn a_sender_that_is_not_the_held_holder_of_its_id_is_dropped() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let held = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: Some(&held),
                networks: facts.networks(),
            }),
            dropped(GrantDrop::SenderNotHeldHolder)
        );
    }

    #[test]
    fn a_network_the_sender_does_not_list_is_dropped_as_not_listed() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: Some(&sender),
                networks: facts.not_listed(),
            }),
            refused(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_network_without_an_own_mailbox_is_dropped_as_no_own_mailbox() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: Some(&sender),
                networks: facts.no_mailbox(),
            }),
            refused(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn the_own_account_is_checked_before_the_holder() {
        let (own, sibling) = own_device(2);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sibling,
                held_holder: None,
                networks: facts.unlisted(),
            }),
            dropped(GrantDrop::SenderIsThisAccount)
        );
    }

    #[test]
    fn the_holder_is_checked_before_the_networks() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: None,
                networks: facts.unlisted(),
            }),
            dropped(GrantDrop::SenderNotHeldHolder)
        );
    }

    #[test]
    fn the_listed_check_is_before_the_mailbox_check() {
        let (own, _) = own_device(1);
        let sender = other_device(1);
        let facts = Passing::new();
        assert_eq!(
            gate(&GrantFacts::SendReady {
                own_account: &own,
                sender: &sender,
                held_holder: Some(&sender),
                networks: facts.unlisted(),
            }),
            refused(GrantRefusal::NetworkNotListed)
        );
    }
}

mod bound_record {
    use super::*;

    fn verdict(
        sender_of_own_account: bool,
        accepted_correspondent: bool,
        networks: impl FnOnce(&Passing) -> NetworkFacts<'_>,
    ) -> GrantVerdict {
        let (own, sibling) = own_device(2);
        let sender = if sender_of_own_account {
            sibling
        } else {
            other_device(1)
        };
        let facts = Passing::new();
        gate(&GrantFacts::BoundRecord {
            own_account: &own,
            sender: &sender,
            accepted_correspondent,
            networks: networks(&facts),
        })
    }

    #[test]
    fn a_grant_of_an_accepted_correspondent_that_lists_the_network_is_held() {
        assert_eq!(verdict(false, true, Passing::networks), GrantVerdict::Keep);
    }

    #[test]
    fn a_sender_of_the_own_account_is_dropped() {
        assert_eq!(
            verdict(true, true, Passing::networks),
            dropped(GrantDrop::SenderIsThisAccount)
        );
    }

    #[test]
    fn a_stranger_is_dropped_as_no_correspondent() {
        assert_eq!(
            verdict(false, false, Passing::networks),
            refused(GrantRefusal::NotACorrespondent)
        );
    }

    #[test]
    fn a_network_the_sender_does_not_list_is_dropped_as_not_listed() {
        assert_eq!(
            verdict(false, true, Passing::not_listed),
            refused(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_network_without_an_own_mailbox_is_dropped_as_no_own_mailbox() {
        assert_eq!(
            verdict(false, true, Passing::no_mailbox),
            refused(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn the_own_account_is_checked_before_the_correspondent() {
        assert_eq!(
            verdict(true, false, Passing::networks),
            dropped(GrantDrop::SenderIsThisAccount)
        );
    }

    #[test]
    fn the_correspondent_is_checked_before_the_networks() {
        assert_eq!(
            verdict(false, false, Passing::unlisted),
            refused(GrantRefusal::NotACorrespondent)
        );
    }
}

mod sibling_batch {
    use super::*;

    /// The names of an entry that claims `account` and `key_hash`, with the
    /// networks `networks` picks, judged for the sibling device 2.
    fn verdict(
        names: impl FnOnce(&AccountId, &RemoteDevice) -> ([u8; 32], [u8; 32]),
        networks: impl FnOnce(&Passing) -> NetworkFacts<'_>,
    ) -> GrantVerdict {
        let (own, sibling) = own_device(2);
        let (account, key_hash) = names(&own, &sibling);
        let facts = Passing::new();
        gate(&GrantFacts::SiblingBatch {
            own_account: &own,
            sender: &sibling,
            entry: Some(SiblingEntry {
                names: EntryNames::new(&account, &key_hash),
                networks: networks(&facts),
            }),
        })
    }

    fn naming_the_sender(own: &AccountId, sibling: &RemoteDevice) -> ([u8; 32], [u8; 32]) {
        (*own.as_bytes(), sibling.key().device_address_hash())
    }

    #[test]
    fn a_one_entry_batch_that_names_the_sender_and_lists_the_network_is_held() {
        assert_eq!(
            verdict(naming_the_sender, Passing::networks),
            GrantVerdict::Keep
        );
    }

    #[test]
    fn a_batch_without_exactly_one_entry_is_dropped() {
        let (own, sibling) = own_device(2);
        assert_eq!(
            gate(&GrantFacts::SiblingBatch {
                own_account: &own,
                sender: &sibling,
                entry: None,
            }),
            dropped(GrantDrop::NotOneEntry)
        );
    }

    #[test]
    fn an_entry_of_another_account_with_the_right_key_hash_is_dropped() {
        let other = *device_of(mothers::provisioning_b(), 1).0.as_bytes();
        assert_eq!(
            verdict(
                |_, sibling| (other, sibling.key().device_address_hash()),
                Passing::networks
            ),
            dropped(GrantDrop::EntryNamesAnotherDevice)
        );
    }

    #[test]
    fn an_entry_of_the_own_account_with_another_key_hash_is_dropped() {
        assert_eq!(
            verdict(
                |own, _| (*own.as_bytes(), other_device(2).key().device_address_hash()),
                Passing::networks
            ),
            dropped(GrantDrop::EntryNamesAnotherDevice)
        );
    }

    #[test]
    fn a_network_the_own_document_does_not_list_is_dropped_as_not_listed() {
        assert_eq!(
            verdict(naming_the_sender, Passing::not_listed),
            refused(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_network_without_an_own_mailbox_is_dropped_as_no_own_mailbox() {
        assert_eq!(
            verdict(naming_the_sender, Passing::no_mailbox),
            refused(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn the_names_are_checked_before_the_networks() {
        let other = *device_of(mothers::provisioning_b(), 1).0.as_bytes();
        assert_eq!(
            verdict(
                |_, sibling| (other, sibling.key().device_address_hash()),
                Passing::unlisted
            ),
            dropped(GrantDrop::EntryNamesAnotherDevice)
        );
    }
}

mod sibling_keep {
    use super::*;

    #[test]
    fn a_sender_that_is_the_holder_of_its_id_is_kept() {
        let (_, sibling) = own_device(2);
        assert_eq!(
            gate(&GrantFacts::SiblingKeep {
                sender: &sibling,
                own_holder: Some(&sibling),
            }),
            GrantVerdict::Keep
        );
    }

    #[test]
    fn a_sender_whose_id_has_no_holder_is_dropped() {
        let (_, sibling) = own_device(2);
        assert_eq!(
            gate(&GrantFacts::SiblingKeep {
                sender: &sibling,
                own_holder: None,
            }),
            dropped(GrantDrop::SenderNotActiveHolder)
        );
    }

    #[test]
    fn a_sender_whose_id_is_held_by_another_key_is_dropped() {
        let (_, sibling) = own_device(2);
        let (_, other_key) = own_device(2);
        assert_eq!(
            gate(&GrantFacts::SiblingKeep {
                sender: &sibling,
                own_holder: Some(&other_key),
            }),
            dropped(GrantDrop::SenderNotActiveHolder)
        );
    }
}

mod send {
    use super::*;

    #[test]
    fn a_grant_for_a_correspondent_that_lists_the_network_may_go_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.networks(),
                mailbox_nodes: &facts.named,
            }),
            Ok(())
        );
    }

    #[test]
    fn a_stranger_gets_no_grant_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: false,
                networks: facts.networks(),
                mailbox_nodes: &facts.named,
            }),
            Err(GrantRefusal::NotACorrespondent)
        );
    }

    #[test]
    fn a_network_the_peer_does_not_list_gets_no_grant_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.not_listed(),
                mailbox_nodes: &facts.named,
            }),
            Err(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_network_without_an_own_mailbox_gets_no_grant_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.no_mailbox(),
                mailbox_nodes: &facts.named,
            }),
            Err(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn the_seal_checks_the_correspondent_before_the_networks() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: false,
                networks: facts.unlisted(),
                mailbox_nodes: &facts.named,
            }),
            Err(GrantRefusal::NotACorrespondent)
        );
    }

    fn before_request(
        accepted_correspondent: bool,
        network: &NetworkId,
        own_mailboxes: &[NetworkId],
        listed: Option<&[NetworkId]>,
    ) -> Result<(), GrantRefusal> {
        // Every mailbox this device has names a node here; the check of the node has its own tests.
        send_refusal(&SendFacts::BeforeRequest {
            accepted_correspondent,
            network,
            own_mailboxes,
            mailbox_nodes: own_mailboxes,
            listed,
        })
    }

    #[test]
    fn a_grant_may_go_before_a_request_when_the_held_contact_lists_the_network() {
        let facts = Passing::new();
        assert_eq!(
            before_request(
                true,
                &facts.public,
                &facts.mailboxes,
                Some(facts.listed.as_slice())
            ),
            Ok(())
        );
    }

    #[test]
    fn a_stranger_gets_no_grant_before_a_request() {
        let facts = Passing::new();
        assert_eq!(
            before_request(false, &facts.public, &facts.mailboxes, None),
            Err(GrantRefusal::NotACorrespondent)
        );
    }

    #[test]
    fn a_network_the_held_contact_does_not_list_gets_no_grant_before_a_request() {
        let facts = Passing::new();
        assert_eq!(
            before_request(
                true,
                &facts.other,
                std::slice::from_ref(&facts.other),
                Some(facts.listed.as_slice())
            ),
            Err(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn no_contact_held_skips_only_the_listed_half_before_a_request() {
        let facts = Passing::new();
        assert_eq!(
            before_request(true, &facts.other, std::slice::from_ref(&facts.other), None),
            Ok(())
        );
        assert_eq!(
            before_request(true, &facts.other, &facts.mailboxes, None),
            Err(GrantRefusal::NoOwnMailbox)
        );
    }

    fn intro_answer(
        sender_of_own_account: bool,
        accepted_correspondent: bool,
        networks: impl FnOnce(&Passing) -> NetworkFacts<'_>,
    ) -> Result<(), GrantRefusal> {
        let (own, sibling) = own_device(2);
        let sender = if sender_of_own_account {
            sibling
        } else {
            other_device(1)
        };
        let facts = Passing::new();
        send_refusal(&SendFacts::IntroAnswer {
            own_account: &own,
            sender: &sender,
            accepted_correspondent,
            networks: networks(&facts),
            mailbox_nodes: &facts.named,
        })
    }

    #[test]
    fn the_intro_answer_to_a_correspondent_that_lists_the_network_may_go() {
        assert_eq!(intro_answer(false, true, Passing::networks), Ok(()));
    }

    #[test]
    fn the_intro_answer_to_the_own_account_is_refused_even_for_a_correspondent() {
        assert_eq!(
            intro_answer(true, true, Passing::networks),
            Err(GrantRefusal::NotACorrespondent)
        );
    }

    #[test]
    fn the_intro_answer_to_a_stranger_is_refused() {
        assert_eq!(
            intro_answer(false, false, Passing::networks),
            Err(GrantRefusal::NotACorrespondent)
        );
    }

    #[test]
    fn the_intro_answer_for_a_sender_with_no_held_contact_lists_no_network() {
        let facts = Passing::new();
        let (own, _) = own_device(1);
        let sender = other_device(1);
        assert_eq!(
            send_refusal(&SendFacts::IntroAnswer {
                own_account: &own,
                sender: &sender,
                accepted_correspondent: true,
                networks: NetworkFacts {
                    network: &facts.public,
                    listed: &[],
                    own_mailboxes: &facts.mailboxes,
                },
                mailbox_nodes: &facts.named,
            }),
            Err(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn the_intro_answer_for_a_network_without_an_own_mailbox_is_refused() {
        assert_eq!(
            intro_answer(false, true, Passing::no_mailbox),
            Err(GrantRefusal::NoOwnMailbox)
        );
    }

    /// Killer: a mailbox no node of this run reads names nothing a contact could write to, so
    /// the grant is refused with its own reason, in the gate and not by the caller after it.
    #[test]
    fn a_mailbox_no_node_reads_gets_no_grant_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.networks(),
                mailbox_nodes: &[],
            }),
            Err(GrantRefusal::NoMailboxNode)
        );
    }

    #[test]
    fn a_mailbox_with_a_node_of_another_network_gets_no_grant_at_the_seal() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.networks(),
                mailbox_nodes: std::slice::from_ref(&facts.other),
            }),
            Err(GrantRefusal::NoMailboxNode)
        );
    }

    #[test]
    fn no_mailbox_node_is_refused_before_a_request_and_for_the_intro_answer() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::BeforeRequest {
                accepted_correspondent: true,
                network: &facts.public,
                own_mailboxes: &facts.mailboxes,
                mailbox_nodes: &[],
                listed: Some(facts.listed.as_slice()),
            }),
            Err(GrantRefusal::NoMailboxNode)
        );
        let (own, _) = own_device(1);
        let sender = other_device(1);
        assert_eq!(
            send_refusal(&SendFacts::IntroAnswer {
                own_account: &own,
                sender: &sender,
                accepted_correspondent: true,
                networks: facts.networks(),
                mailbox_nodes: &[],
            }),
            Err(GrantRefusal::NoMailboxNode)
        );
    }

    #[test]
    fn the_mailbox_node_is_checked_after_the_mailbox_and_the_listed_network() {
        let facts = Passing::new();
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.no_mailbox(),
                mailbox_nodes: &[],
            }),
            Err(GrantRefusal::NoOwnMailbox),
            "no mailbox is the earlier reason"
        );
        assert_eq!(
            send_refusal(&SendFacts::Seal {
                accepted_correspondent: true,
                networks: facts.not_listed(),
                mailbox_nodes: &[],
            }),
            Err(GrantRefusal::NetworkNotListed),
            "an unlisted network is the earlier reason"
        );
    }
}
