// SPDX-License-Identifier: AGPL-3.0-only
//! Revoking a device in every network of the account (ADR 0025 section 10). A node of one network
//! holds the list of that network alone, so a revocation reaches a network only by a connection
//! there.
//!
//! The networks come first: another device may have joined one, so the own `IdentityDoc` is read at
//! a node of the public network before anything else (`crate::own_doc`). When none gives it the
//! revocation goes on in the networks known here, and the result says that they were not checked.
//!
//! One list is signed for all of them. Every network is asked first for the list it serves, one
//! after another in ascending order of the network id, and the new list is signed over all the
//! lists that came, so no network that answered refuses it as old. The first network that answered
//! takes the list over the connection that is still open; each other one gets the kept bytes over a
//! new connection. A network that did not answer is not dialled again in the call: the profile
//! holds its name since the keep, and the check of the own list there sends the list later.
//!
//! A device that revokes its own key sends nothing after this call, so it takes its entries and its
//! permits before the list is signed, and the result alone names the networks it did not reach.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_platform::error_chain::chain_text;

use super::revoke::CheckedRevocation;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identifiers::{DeviceAuthPublicKey as SdkDeviceAuthPublicKey, NetworkId},
    mailbox_vault::SendPermit,
    node_roles::check_nodes,
    own_doc::DocUse,
    own_list::{OwnListError, OwnListSubject, fetch_served, publish_kept_list},
    own_recheck::{NetworkNodes, check_at},
    port::{DirectoryConnector, DirectoryNode},
    profile::{
        Profile, UnreachedNetwork, UnreachedReason, UserAuthorization, capability::NetworkEntry,
        own_exit::OwnExitError,
    },
    revocation::{RevocationError, RevocationReach, Revoked},
};

impl Profile {
    /// Revokes `key`, the key of another device of the account, in every network of the account,
    /// behind the password confirmation `authorization` (spec section 3.2). One list is signed over
    /// the kept list and those the nodes serve, every tombstone included, so no revoked key comes
    /// back; it is kept before it leaves, and the rotation of the mailbox write keys starts in the
    /// same keep (ADR 0027 section 2.8, trigger b). It is sent once in each network of `nodes`. A
    /// network with no entry in `nodes` counts as not reached, so the caller takes the networks
    /// from [`Profile::newest_account_networks`]. A document of the account that joins the networks
    /// of two devices is signed first when it is needed. The networks not reached stay named in the
    /// profile ([`Profile::networks_without_revocation`]) and the check of the own list sends the
    /// list there later, also after a restart.
    ///
    /// A key that the served lists show revoked already publishes nothing only when nothing is left
    /// to sign: no offered key is recorded, the served list holds the devices of the join, and the
    /// kept list is the served one or older. Otherwise the join is signed (ADR 0025 section 9.9).
    ///
    /// # Errors
    /// Before anything is read from the network: [`RevocationError::Authorization`] when the
    /// authorization was made for another account or device; [`RevocationError::Profile`] when the
    /// seed of the profile cannot be opened or its listing is unconfirmed
    /// ([`ProfileError::ListingUnconfirmed`](crate::profile::ProfileError::ListingUnconfirmed));
    /// [`RevocationError::Sdk`] with `OwnKeyStandby` or `OwnDeviceRemoved` for the standing of this
    /// device, which then revokes no other device.
    ///
    /// With `RevocationError::Sdk` no list was signed: `OwnRecordInvalid` when `key` is in no list,
    /// `NoNodeAddress` when `nodes` names no node of a network of the account, and the first
    /// failure when no network answered. An error after the keep ([`RevocationError::kept`]) is
    /// returned only when no network took the list.
    pub async fn revoke_device_in_networks<C: DirectoryConnector>(
        &self,
        authorization: UserAuthorization,
        connector: &C,
        nodes: &[NetworkNodes],
        key: &SdkDeviceAuthPublicKey,
    ) -> Result<RevocationReach, RevocationError> {
        let account = self.stored_account()?;
        let target = Some(key.to_crypto());
        revoke_in_networks(&account, self, authorization, connector, nodes, target).await
    }

    /// Revokes the key of this device in every network of the account, as
    /// [`Profile::revoke_device_in_networks`]. An active and a standby device may do it, a removed
    /// one signs nothing (ADR 0027 section 2.4). This device sends nothing after the call: the
    /// networks the result names learn the revocation from another device of the account, once that
    /// device is opened.
    ///
    /// # Errors
    /// [`OwnExitError::Refused`] for the standing of this device and for every failure before the
    /// signature; [`OwnExitError::Profile`] when the seed of the profile cannot be opened;
    /// [`OwnExitError::Revocation`] for an authorization made for another account or device, and
    /// for a list that is kept and that no network took.
    pub async fn revoke_own_key_in_networks<C: DirectoryConnector>(
        &self,
        authorization: UserAuthorization,
        connector: &C,
        nodes: &[NetworkNodes],
    ) -> Result<RevocationReach, OwnExitError> {
        let account = self.stored_account()?;
        revoke_in_networks(&account, self, authorization, connector, nodes, None)
            .await
            .map_err(OwnExitError::of_revocation)
    }
}

/// A network whose node answered with what it serves.
struct Answered<'a> {
    network: NetworkId,
    address: &'a str,
}

/// The network that takes the new list first, with its open connection.
struct Signing<N: DirectoryNode> {
    index: usize,
    directory: DirectoryClient<N>,
}

/// The networks of the account, as the newest document that was read names them.
struct AccountNetworks<'a> {
    networks: Vec<NetworkId>,
    /// Whether a node of the public network gave the document.
    checked: bool,
    /// The nodes of the public network that gave no connection, which the call does not dial again.
    down: Vec<&'a str>,
    /// Why the first of them gave none.
    error: Option<SdkError>,
}

/// What the first round learned.
struct FirstRound<'a, N: DirectoryNode> {
    answered: Vec<Answered<'a>>,
    signing: Signing<N>,
    /// The lists served, the one of the signing network first.
    lists: Vec<VerifiedOwnList>,
}

/// What a device that revokes its own key needs to send the list once in one network.
struct LastPass<'a> {
    entry: NetworkEntry<'a>,
    permit: SendPermit<'a>,
}

async fn revoke_in_networks<C: DirectoryConnector>(
    account: &Account,
    profile: &Profile,
    authorization: UserAuthorization,
    connector: &C,
    nodes: &[NetworkNodes],
    target: Option<DeviceAuthPublicKey>,
) -> Result<RevocationReach, RevocationError> {
    let (checked, spent) = CheckedRevocation::check(account, profile, authorization, target)?;
    let asked = ask_for_the_networks(account, profile, connector, nodes).await?;
    let networks_checked = asked.checked;
    let networks = asked.networks.clone();
    let subject = checked.subject();
    let key = target.map_or_else(|| profile.signer().public_key().map_err(SdkError::from), Ok)?;
    let FirstRound {
        mut answered,
        signing: Signing {
            index,
            mut directory,
        },
        lists,
    } = first_round(profile, connector, &subject, asked, nodes, &key).await?;
    let signing = answered.remove(index).network;
    // Before the list is signed: its keep makes a device that revokes its own key a removed one.
    let passes = match target {
        None => last_passes(profile, &answered)?,
        Some(_) => Vec::new(),
    };
    let outcome = match checked.publish(spent, &mut directory, &lists).await {
        Err(error) if !error.kept() => return Err(error),
        kept => kept,
    };
    drop(directory);
    let unreached = if target.is_none() {
        let mut reached = send_with_passes(profile, connector, &answered, passes).await;
        if outcome.is_ok() {
            reached.push(&signing);
        }
        left_to_another_device(&networks, &reached)
    } else {
        for Answered { network, address } in &answered {
            let (account_id, keys) = (subject.account_id, subject.keys);
            let check = check_at(profile, connector, network, address, account_id, keys).await;
            taken_or_logged(check.map(|()| true));
        }
        still_waiting(profile, &networks)
    };
    let nobody_took_it = networks
        .iter()
        .all(|network| unreached.iter().any(|left| left.network == *network));
    let revoked = match outcome {
        Err(error) if nobody_took_it => return Err(error),
        Err(_) => Revoked {
            version: checked.kept_version()?,
            published: true,
        },
        Ok(revoked) => revoked,
    };
    Ok(RevocationReach {
        revoked,
        unreached,
        networks_checked,
    })
}

/// Reads the newest document of the account at the first node of the public network that gives it.
/// A device on standby signs nothing for the account but the end of its own key, so it only learns.
async fn ask_for_the_networks<'a, C: DirectoryConnector>(
    account: &Account,
    profile: &Profile,
    connector: &C,
    nodes: &'a [NetworkNodes],
) -> Result<AccountNetworks<'a>, SdkError> {
    let may_sign = profile.refuse_linking_unless_active(profile.account_id(), &[]);
    let usage = match may_sign {
        Ok(()) => DocUse::Sign {
            account,
            joined: None,
        },
        Err(_) => DocUse::Learn,
    };
    let mut named = None;
    let mut down = Vec::new();
    let mut error = None;
    for address in check_nodes(addresses_in(nodes, &NetworkId::public())) {
        let entry = NetworkEntry::public();
        let mut directory = match DirectoryClient::connect(connector, entry, address).await {
            Ok(directory) => directory,
            Err(refused) => {
                down.push(address);
                error.get_or_insert(SdkError::from(refused));
                continue;
            }
        };
        match profile.take_over_own_doc(&mut directory, usage).await {
            Ok(networks) => {
                named = Some(networks);
                break;
            }
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "the account document was not read");
            }
        }
    }
    let checked = named.is_some();
    Ok(AccountNetworks {
        networks: profile.networks_with(named.unwrap_or_default())?,
        checked,
        down,
        error,
    })
}

/// The addresses that `nodes` names for `network`.
fn addresses_in<'a>(nodes: &'a [NetworkNodes], network: &NetworkId) -> &'a [String] {
    nodes
        .iter()
        .find(|nodes| nodes.network() == network)
        .map_or(&[][..], NetworkNodes::addresses)
}

/// One pass for each network of `others`, in their order.
fn last_passes<'a>(
    profile: &'a Profile,
    others: &[Answered<'_>],
) -> Result<Vec<LastPass<'a>>, SdkError> {
    let pass = |other: &Answered<'_>| {
        Ok(LastPass {
            entry: profile.network_entry(&other.network)?,
            permit: profile.refuse_sending_when_removed()?,
        })
    };
    others.iter().map(pass).collect()
}

/// Sends the kept list once in each network of `others` with its pass of `passes`; the networks
/// whose node took it.
async fn send_with_passes<'a, C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    others: &'a [Answered<'_>],
    passes: Vec<LastPass<'_>>,
) -> Vec<&'a NetworkId> {
    let mut reached = Vec::new();
    for (other, pass) in others.iter().zip(passes) {
        if taken_or_logged(send_last(profile, connector, other.address, pass).await) {
            reached.push(&other.network);
        }
    }
    reached
}

/// Asks each network of `asked` for the list it serves, over one connection at a time beside the
/// one that is held: a node takes few connections of one device at once. The held one is that of
/// the first network whose list does not revoke `key`, or of the first that serves a list.
async fn first_round<'a, C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    subject: &OwnListSubject<'_>,
    asked: AccountNetworks<'_>,
    nodes: &'a [NetworkNodes],
    key: &DeviceAuthPublicKey,
) -> Result<FirstRound<'a, C::Node>, RevocationError> {
    let mut answered = Vec::new();
    let mut lists = Vec::new();
    let mut signing: Option<Signing<C::Node>> = None;
    let mut signs_new = false;
    let mut first_error = asked.error;
    for network in &asked.networks {
        for address in check_nodes(addresses_in(nodes, network)) {
            if network.is_public() && asked.down.contains(&address) {
                continue;
            }
            match ask(profile, connector, subject, network, address).await {
                Ok((directory, list)) => {
                    let index = answered.len();
                    answered.push(Answered {
                        network: network.clone(),
                        address,
                    });
                    if let Some(list) = list {
                        let seen: Vec<&VerifiedOwnList> = lists.iter().chain([&list]).collect();
                        let base = match profile.next_list_base(subject.account_id, &seen, None) {
                            Ok(base) => base,
                            Err(error) => {
                                tracing::warn!(error = %chain_text(&error), "the list of a network cannot be joined with the others");
                                first_error.get_or_insert(error);
                                break;
                            }
                        };
                        let is_new = !base.revoked_in(list.devices(), key);
                        if signing.is_none() || (is_new && !signs_new) {
                            signing = Some(Signing { index, directory });
                            signs_new = is_new;
                            lists.insert(0, list);
                        } else {
                            lists.push(list);
                        }
                    }
                    break;
                }
                Err(error) => {
                    tracing::warn!(error = %chain_text(&error), "a network was not reached for a revocation");
                    first_error.get_or_insert(error);
                }
            }
        }
    }
    let Some(signing) = signing else {
        let error = first_error.unwrap_or(if answered.is_empty() {
            SdkError::NoNodeAddress
        } else {
            SdkError::OwnRecordsNotPublished
        });
        return Err(error.into());
    };
    Ok(FirstRound {
        answered,
        signing,
        lists,
    })
}

/// The list that the node at `address` serves in `network`, over a connection that stays open;
/// `None` when it holds none, or one that does not verify.
async fn ask<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    subject: &OwnListSubject<'_>,
    network: &NetworkId,
    address: &str,
) -> Result<(DirectoryClient<C::Node>, Option<VerifiedOwnList>), SdkError> {
    let entry = profile.network_entry(network)?;
    let mut directory = DirectoryClient::connect(connector, entry, address).await?;
    match fetch_served(&mut directory, profile, subject).await {
        Ok(list) => Ok((directory, Some(list))),
        Err(OwnListError::DeviceListMissing(_) | OwnListError::ServedInvalid(_)) => {
            Ok((directory, None))
        }
        Err(error) => Err(error.into()),
    }
}

/// Sends the kept list once with a pass from before the own key was revoked.
async fn send_last<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    address: &str,
    pass: LastPass<'_>,
) -> Result<bool, SdkError> {
    let mut directory = DirectoryClient::connect(connector, pass.entry, address).await?;
    publish_kept_list(&mut directory, profile, pass.permit).await
}

/// Whether a send reached its network; a failure is logged, and its network stays unreached.
fn taken_or_logged(sent: Result<bool, SdkError>) -> bool {
    sent.unwrap_or_else(|error| {
        tracing::warn!(error = %chain_text(&error), "a network did not take a revocation");
        false
    })
}

/// The networks of the account that this removed device did not reach.
fn left_to_another_device(networks: &[NetworkId], reached: &[&NetworkId]) -> Vec<UnreachedNetwork> {
    networks
        .iter()
        .filter(|network| !reached.contains(network))
        .map(|network| UnreachedNetwork::new(network.clone(), UnreachedReason::AnotherDevice))
        .collect()
}

/// The networks the profile names as not reached. The list is kept, so a record that cannot be read
/// does not make the revocation fail: then every network counts as not reached.
fn still_waiting(profile: &Profile, networks: &[NetworkId]) -> Vec<UnreachedNetwork> {
    profile.networks_without_revocation().unwrap_or_else(|error| {
        tracing::warn!(error = %chain_text(&error), "the networks not reached could not be read");
        let waiting = |network: &NetworkId| {
            UnreachedNetwork::new(network.clone(), UnreachedReason::NextCheck)
        };
        networks.iter().map(waiting).collect()
    })
}

#[cfg(test)]
mod tests;
