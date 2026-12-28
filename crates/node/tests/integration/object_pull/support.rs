// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the owner, and the nodes that hold the objects of a pull.

use std::{
    future::pending,
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use libp2p::{Multiaddr, core::muxing::SubstreamBox, identity::Keypair};
use pigeon_crypto::hex;
use pigeon_net::blocks::{BlockProvider, Refusal, serve};
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, ObjectRoot},
};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::{
    block_download::{
        holder::{Holder, Lent, Shelf},
        through_a_node::{Wire, listen},
    },
    block_serving::{BLOCKS, Data, OBJECT_BYTES, PRIVATE, STORE, object},
    common::{
        NodeProcess, OPERATOR_KEY_BYTES, WAIT,
        fixture::{Fixture, provision_if_fresh},
        raw_streams::RawClient,
    },
    private_network_process::{free_port, network_key, private_peer, seal_key_file},
};

/// A data directory with an identity that [`Data::serve`] does not give, so two nodes can meet.
pub(super) fn second() -> Data {
    let data = Data::new();
    provision_if_fresh(data.0.path(), Fixture::B);
    data
}

/// A command of the owner that runs. It ends with the test.
pub(super) struct Running(Option<Child>);

impl Running {
    /// `pigeon-node <options> object <arguments>` on `data`.
    pub(super) fn start(data: &Data, options: &[&str], arguments: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
        command
            .arg("--data-dir")
            .arg(data.0.path())
            .args(STORE)
            .args(options)
            .arg("object")
            .args(arguments)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self(Some(command.spawn().unwrap()))
    }

    /// What it said, once it ended.
    pub(super) async fn ended(mut self) -> Output {
        let mut child = self.0.take().unwrap();
        let deadline = Instant::now() + WAIT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                child.kill().unwrap();
                panic!("the command does not end: {:?}", child.wait_with_output());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn text(root: ObjectRoot) -> String {
    hex::encode(root.as_bytes())
}

/// Orders the public object `root` from the node at `peer` and waits for the end.
pub(super) async fn pull(data: &Data, root: ObjectRoot, peer: &str) -> Output {
    let arguments = ["pull", "--peer", peer, &text(root)];
    Running::start(data, &[], &arguments).ended().await
}

/// The exit code and the standard output.
pub(super) fn said(output: &Output) -> (Option<i32>, String) {
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    (output.status.code(), stdout)
}

/// The answer to a pull that got the whole object.
pub(super) fn pulled(root: ObjectRoot) -> (Option<i32>, String) {
    let line = format!("pulled object={} bytes={OBJECT_BYTES}\n", text(root));
    (Some(0), line)
}

/// The rows of every table of the objects.
pub(super) fn rows(data: &Data) -> i64 {
    let raw = rusqlite::Connection::open(data.0.path().join("objects.db")).unwrap();
    let mut tables = raw
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let names = tables.query_map([], |row| row.get::<_, String>(0)).unwrap();
    names
        .map(|name| {
            let count = format!("SELECT count(*) FROM \"{}\"", name.unwrap());
            raw.query_row(&count, [], |row| row.get::<_, i64>(0))
                .unwrap()
        })
        .sum()
}

/// A node of the test that holds one object, and may say nothing to some requests.
pub(super) struct Scripted {
    holder: Arc<Holder>,
    is_silent: fn(&BlockRequest) -> bool,
    asked: Mutex<Vec<BlockRequest>>,
}

impl Scripted {
    pub(super) fn new(name: u8, is_silent: fn(&BlockRequest) -> bool) -> Arc<Self> {
        Arc::new(Self {
            holder: Arc::new(Holder::of(&object(name), BlockSize::MIN)),
            is_silent,
            asked: Mutex::default(),
        })
    }

    pub(super) fn root(&self) -> ObjectRoot {
        *self.holder.manifest().object_root()
    }

    /// The requests that it got, answered or not.
    pub(super) fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    /// Whether it got `count` requests within [`WAIT`].
    pub(super) async fn is_asked(&self, count: usize) -> bool {
        let deadline = Instant::now() + WAIT;
        while self.asked() < count && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.asked() >= count
    }

    /// Serves each stream of the block protocol that the node opens.
    pub(super) fn serve_on(self: &Arc<Self>, mut streams: UnboundedReceiver<SubstreamBox>) {
        let scripted = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(stream) = streams.recv().await {
                let scripted = Arc::clone(&scripted);
                tokio::spawn(async move {
                    // Another protocol, such as `identify`, is refused.
                    if let Ok(stream) = listen(stream, BLOCKS).await {
                        let _ = serve(Wire(stream), &*scripted).await;
                    }
                });
            }
        });
    }
}

impl BlockProvider for Scripted {
    type Object = Lent;

    async fn admit(&self, request: &BlockRequest) -> Result<Lent, Refusal> {
        self.asked.lock().unwrap().push(*request);
        if (self.is_silent)(request) {
            pending::<()>().await;
        }
        Shelf(Arc::clone(&self.holder)).admit(request).await
    }
}

/// An address where nobody listens, of the peer with the key `key`. The peer is connected
/// already, so nobody dials it.
pub(super) fn address_of(key: &Keypair) -> String {
    format!("/ip4/127.0.0.1/tcp/9/p2p/{}", key.public().to_peer_id())
}

/// A node with the private network `0a`, whose owner lists one peer or more.
pub(super) struct Private {
    pub(super) data: Data,
    listen: String,
    pub(super) listed: Keypair,
    /// The addresses in the list of the owner: at first the one of `listed`.
    pub(super) addresses: Vec<String>,
}

impl Private {
    pub(super) fn new() -> Self {
        let data = Data::new();
        seal_key_file(data.0.path(), &OPERATOR_KEY_BYTES, 0x0a, 0x0a);
        let listed = Keypair::ed25519_from_bytes([0x11; 32]).unwrap();
        Self {
            data,
            listen: format!("/ip4/127.0.0.1/tcp/{}", free_port()),
            addresses: vec![address_of(&listed)],
            listed,
        }
    }

    /// The options that name the network and its peers.
    pub(super) fn options(&self) -> Vec<String> {
        let mut options = PRIVATE.map(str::to_owned).to_vec();
        for peer in &self.addresses {
            options.extend(["--private-peer".to_owned(), format!("0a={peer}")]);
        }
        options
    }

    /// Starts the node; its public address and the one on the network.
    pub(super) fn serve(&self) -> (NodeProcess, Multiaddr, Multiaddr) {
        self.serve_with(&[])
    }

    /// Starts the node with `more` options.
    pub(super) fn serve_with(&self, more: &[&str]) -> (NodeProcess, Multiaddr, Multiaddr) {
        let listen = format!("0a={}", self.listen);
        let options = self.options();
        let mut all: Vec<&str> = options.iter().map(String::as_str).collect();
        all.extend(STORE);
        all.extend(["--private-listen", &listen]);
        all.extend(more);
        let (node, public) = self.data.serve(&all);
        let peer = private_peer(&node.wait_log(&["private network listening"]));
        let private = format!("{}{peer}", self.listen).parse().unwrap();
        (node, public, private)
    }

    /// The member `key` on the network, which serves from `holder`.
    pub(super) async fn member(
        &self,
        address: &Multiaddr,
        key: &Keypair,
        holder: &Arc<Scripted>,
    ) -> RawClient {
        let network = network_key(self.data.0.path(), &OPERATOR_KEY_BYTES, 0x0a);
        let (client, streams) = RawClient::connect_pnet_taking(address, key, network).await;
        holder.serve_on(streams);
        client
    }

    /// An `object` command for the network.
    pub(super) fn command(&self, action: &str, arguments: &[&str]) -> Running {
        let options = self.options();
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        let arguments = [&[action, "--network", "0a"], arguments].concat();
        Running::start(&self.data, &options, &arguments)
    }

    /// Orders `root` from the peer with the key `from`.
    pub(super) fn pull(&self, root: ObjectRoot, from: &Keypair) -> Running {
        self.command("pull", &["--peer", &address_of(from), &text(root)])
    }
}
