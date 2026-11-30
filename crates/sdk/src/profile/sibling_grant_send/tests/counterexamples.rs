// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewer's counterexamples to the sibling step (row W9 of spec section
//! 3.2.1; spec section 4.5.7, "The account's own remaining devices"; ADR 0025
//! options B3 and C4): what a hostile class N node can answer that the
//! acceptance tests beside this module do not try. The grant is a private
//! write key, so each shape is one where a wrong step would seal it for a
//! device the own list does not name:
//!
//! - the own list the node serves is signed by another account: a step that
//!   does not verify it under the keys of the own account sends to the devices
//!   that list names;
//! - in the slot of a sibling the node serves the bundle of another account
//!   and that account's records under its own id: a step that verifies the
//!   bundle under the records fetched for the bundle's account accepts it;
//! - in the slot of a sibling the node serves a bundle the own account signed
//!   for a key the list does not name (the bundle of an earlier holder of that
//!   id): a step that checks the account and not the listed key accepts it.
//!
//! Each test keeps an honest sibling that still gets its blob, so a step that
//! sends nothing is red too.

use std::future::Future;

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, one_time_prekey_batch},
};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, RecordKind};

use super::{
    mesh::Mesh,
    scene::{Household, NODE, clock, public},
};
use crate::{
    error::{SdkError, TransportError},
    port::{DirectoryConnector, DirectoryNode, NodeConnector, ViaClient},
    profile::SiblingReport,
    test_signing,
};

/// The device ids a stored blob was for, ascending.
fn stored_devices(home: &Household) -> Vec<u8> {
    let mut devices: Vec<u8> = home
        .mesh
        .stored_intros()
        .iter()
        .map(|(device_id, ..)| *device_id)
        .collect();
    devices.sort_unstable();
    devices
}

/// The first records of device `id` of the account of `seed`, made for a fresh
/// device key; the node serves the bundle and its one-time prekeys in the slot
/// of device `id` of the own account.
fn serve_a_bundle_made_by(
    home: &Household,
    seed: &[u8],
    id: u8,
) -> pigeon_core::registration::FirstRecords {
    let account = Account::for_device(
        crate::test_seed::from_provisioning(seed).unwrap(),
        DeviceId::new(id).unwrap(),
        RegistrationId::generate(),
    );
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let mut records = test_signing::first_records(
        &account,
        &key,
        network_ids(&[public().as_bytes().to_vec()]).unwrap(),
        &*clock(),
    )
    .unwrap();
    let batch = one_time_prekey_batch(
        &account.batch_signer(&key).unwrap(),
        &mut records.private_prekeys,
        b"mesh node",
        FIRST_VERSION,
        PublicationRoom::check(0, 3).unwrap(),
        &|_| false,
    )
    .unwrap();
    home.mesh
        .serve_bundle(id, records.device_bundle.clone(), batch.one_time_prekeys);
    records
}

/// A directory connection of the mesh that also answers, for one other
/// account, that account's own `IdentityDoc` and `DeviceList`: the records a
/// hostile node holds for the account whose bundle it planted.
struct WithForeignRecords<N: DirectoryNode> {
    inner: N,
    account: [u8; 32],
    doc: Vec<u8>,
    list: Vec<u8>,
}

impl<N: DirectoryNode> DirectoryNode for WithForeignRecords<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        match request {
            DirectoryRequest::FetchRecord { kind, account_id } if account_id == self.account => {
                let record = match kind {
                    RecordKind::IdentityDoc => self.doc.clone(),
                    RecordKind::DeviceList | RecordKind::Profile => self.list.clone(),
                };
                Ok(DirectoryResponse::FetchRecord { record })
            }
            other => self.inner.request(other, via).await,
        }
    }
}

/// The mesh, with [`WithForeignRecords`] on every directory connection.
struct ForeignMesh {
    mesh: Mesh,
    account: [u8; 32],
    doc: Vec<u8>,
    list: Vec<u8>,
}

impl DirectoryConnector for ForeignMesh {
    type Node = WithForeignRecords<<Mesh as DirectoryConnector>::Node>;

    async fn connect_directory(&self, address: &str) -> Result<Self::Node, TransportError> {
        Ok(WithForeignRecords {
            inner: self.mesh.connect_directory(address).await?,
            account: self.account,
            doc: self.doc.clone(),
            list: self.list.clone(),
        })
    }
}

impl NodeConnector for ForeignMesh {
    type Own = <Mesh as NodeConnector>::Own;
    type Outbound = <Mesh as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        self.mesh.connect_own(address)
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.mesh.connect_outbound(address)
    }
}

/// One run of the sibling step of the rotating device over `connector`.
async fn run_over<C: NodeConnector + DirectoryConnector>(
    home: &Household,
    connector: &C,
) -> Result<SiblingReport, SdkError> {
    let rotating = home.rotating();
    let handle = rotating.profile.device_account().unwrap();
    rotating
        .profile
        .send_sibling_grants(
            &handle,
            connector,
            &[NODE],
            &Household::new_grant(),
            clock(),
        )
        .await
}

/// The node serves, as the own `DeviceList`, a list that names every device of
/// the household but is signed by another account. No sibling is known from
/// it: no bundle is fetched (no one-time prekey spent) and no blob is sent.
#[tokio::test]
async fn an_own_list_signed_by_another_account_gives_no_bundle_fetch_and_no_blob() {
    let home = Household::new(3);
    let other =
        Account::from_seed_bytes(mothers::provisioning_b(), RegistrationId::generate()).unwrap();
    let identity = other.identity().unwrap();
    let identity_pq = other.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let devices: DeviceSet = home.listing();
    home.serve(test_signing::device_list(&signer, 3, &devices).unwrap());

    let result = home.run().await;

    assert!(result.is_err(), "no sibling is known: {result:?}");
    assert_eq!(home.mesh.bundle_fetches(), 0, "no one-time prekey spent");
    assert!(home.mesh.intro_addresses().is_empty(), "no intro send");
    assert!(stored_devices(&home).is_empty(), "no blob stored");
}

/// R CANDIDATE 2 of the card: in the slot of sibling 2 the node serves the
/// bundle of another account's device 2, and it also serves that account's
/// own `IdentityDoc` and `DeviceList`, which list the bundle's key. The bundle
/// verifies under those records, never under the own account and the key the
/// own list names, so sibling 2 gets no blob and sibling 3 gets its own.
#[tokio::test]
async fn a_foreign_bundle_with_its_own_records_served_beside_it_gets_no_blob() {
    let home = Household::new(3);
    let foreign = serve_a_bundle_made_by(&home, mothers::provisioning_b(), 2);
    let foreign_id =
        Account::from_seed_bytes(mothers::provisioning_b(), RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
    let connector = ForeignMesh {
        mesh: home.mesh.clone(),
        account: *foreign_id.as_bytes(),
        doc: foreign.identity_doc.clone(),
        list: foreign.device_list.clone(),
    };

    let report = run_over(&home, &connector).await.unwrap();

    assert_eq!(
        stored_devices(&home),
        [3],
        "no session to the other account"
    );
    assert_eq!(
        home.mesh.bundle_fetches_of(2),
        1,
        "the bundle was asked for"
    );
    assert_eq!((report.sent(), report.pending()), (1, 1));
}

/// In the slot of sibling 2 the node serves a bundle the own account signed for
/// device 2 under a key the own list does not name: the bundle of an earlier
/// holder of id 2, kept and replayed by the node. The account matches and the
/// key does not, so sibling 2 gets no blob and sibling 3 gets its own.
#[tokio::test]
async fn an_own_account_bundle_for_a_key_the_list_does_not_name_gets_no_blob() {
    let home = Household::new(3);
    serve_a_bundle_made_by(&home, mothers::provisioning_a(), 2);

    let report = home.run().await.unwrap();

    assert_eq!(stored_devices(&home), [3], "no session to an unlisted key");
    assert_eq!(
        home.mesh.bundle_fetches_of(2),
        1,
        "the bundle was asked for"
    );
    assert_eq!((report.sent(), report.pending()), (1, 1));
}
