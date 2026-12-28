// SPDX-License-Identifier: AGPL-3.0-only
//! The memory of a node that runs 3 private networks, with every connection of
//! its total open and the credit of the client streams spent (ADR 0021 section
//! 2.14). The networks take their connections out of the one total, so the terms
//! of the ADR stay the bound. Bulk writes are the light case: one-byte frames can
//! hold 3 credits a stream, and `transport` measures those.

use super::{BASELINE, STREAM_CREDIT, peak_resident_bytes};
use crate::{
    common::{NodeProcess, OPERATOR_KEY_BYTES, raw_streams::RawClient, test_keypair},
    private_network_process::{free_port, network_key, seal_key_file},
};

use std::time::{Duration, Instant};

use libp2p::{
    Multiaddr,
    futures::{AsyncWriteExt as _, future::join_all},
};
use pigeon_net::transport::transport_stream_limit;
use pigeon_platform::data_dir::private_tempdir;

/// The connections of the defaults: the public instance and 3 networks of 16.
const PUBLIC: usize = 70;
const PRIVATE: usize = 16;
const NETWORKS: [u8; 3] = [0x0a, 0x0b, 0x0c];
/// `V` at the default stream cap, less the four streams of `identify`.
const STREAMS: usize = transport_stream_limit(4) - 4;
/// The transport windows and the frame bodies of 118 connections, the largest
/// terms of the sum (ADR 0021 section 2.14).
const TRANSPORT_TERMS: usize = 1_229_212_608 + 118 * (1 << 20);
/// When the peak is read: the node ends a negotiation after 10 s, and every
/// window is full before.
const READ_AFTER: Duration = Duration::from_secs(9);

/// Spends the credit of one stream: it asks `ls` in bulk and never reads the
/// answers, so the node stops reading the stream. The stream stays open.
async fn spend_credit(client: &RawClient) -> libp2p::core::muxing::SubstreamBox {
    let mut stream = client.open().await.unwrap();
    let mut bytes = b"\x13/multistream/1.0.0\n".to_vec();
    while bytes.len() < STREAM_CREDIT {
        bytes.extend_from_slice(b"\x03ls\n");
    }
    bytes.truncate(STREAM_CREDIT);
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
    stream
}

#[ignore = "opens 118 connections and fills every window; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_of_three_private_networks_with_full_windows_stays_under_the_sum() {
    let dir = private_tempdir().unwrap();
    let mut flags = vec![
        "--listen".to_owned(),
        "/ip4/127.0.0.1/tcp/0".to_owned(),
        // One address opens every connection, and no client proves its work.
        "--max-incoming-per-prefix".to_owned(),
        "118".to_owned(),
        "--max-incoming-per-ipv6-48".to_owned(),
        "118".to_owned(),
        "--max-incoming-per-ipv6-32".to_owned(),
        "118".to_owned(),
        "--proof-deadline-secs".to_owned(),
        "30".to_owned(),
    ];
    let mut private: Vec<Multiaddr> = Vec::new();
    for id in NETWORKS {
        seal_key_file(dir.path(), &OPERATOR_KEY_BYTES, id, id);
        let address = format!("/ip4/127.0.0.1/tcp/{}", free_port());
        flags.extend([
            "--private-network".to_owned(),
            format!("{id:02x}"),
            "--private-listen".to_owned(),
            format!("{id:02x}={address}"),
        ]);
        private.push(address.parse().unwrap());
    }
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let node = NodeProcess::spawn(dir.path(), &flags);
    let public = node.listen_addr("/tcp/");
    let before = peak_resident_bytes(node.pid());

    // One at a time: the handshakes of one address stay under their share.
    let mut clients = Vec::new();
    for _ in 0..PUBLIC {
        clients.push(RawClient::connect_tcp(&public).await);
    }
    for (id, address) in NETWORKS.iter().zip(&private) {
        for _ in 0..PRIVATE {
            let key = network_key(dir.path(), &OPERATOR_KEY_BYTES, *id);
            clients.push(RawClient::connect_pnet_as(address, &test_keypair(), key).await);
        }
    }
    let connected = peak_resident_bytes(node.pid());

    let started = Instant::now();
    let streams = join_all(
        clients
            .iter()
            .flat_map(|client| (0..STREAMS).map(move |_| spend_credit(client))),
    )
    .await;
    assert!(started.elapsed() < READ_AFTER, "the fill took too long");
    // The last bytes may still sit in a socket buffer.
    tokio::time::sleep_until((started + READ_AFTER).into()).await;
    let peak = peak_resident_bytes(node.pid());
    let sent = streams.len() * STREAM_CREDIT;
    println!(
        "VmHWM of the node: before {} MiB, {} connections {} MiB, full windows {} MiB; {} streams \
         sent {} MiB; the transport terms of the ADR are {} MiB",
        before >> 20,
        clients.len(),
        connected >> 20,
        peak >> 20,
        streams.len(),
        sent >> 20,
        TRANSPORT_TERMS >> 20,
    );
    assert_eq!(clients.len(), 118);
    assert!(
        peak - before > sent / 2,
        "the node held {} B of {sent} B: the windows were not full",
        peak - before
    );
    assert!(
        peak < TRANSPORT_TERMS + BASELINE,
        "the node held {peak} B, over the terms of its 118 connections"
    );
}
