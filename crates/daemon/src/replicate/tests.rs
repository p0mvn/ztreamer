use std::{
    future,
    net::SocketAddr,
    num::NonZeroUsize,
    path::Path,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use chrono::Utc;
use ed25519_zebra::SigningKey;
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::{Instant, timeout},
};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::{
    Status,
    transport::{Endpoint, Server},
};
use tonic_health::pb::{
    HealthCheckRequest, health_check_response::ServingStatus, health_client::HealthClient,
};
use tonic_reflection::pb::v1::{
    ServerReflectionRequest, server_reflection_client::ServerReflectionClient,
    server_reflection_request::MessageRequest, server_reflection_response::MessageResponse,
};
use zakura_chain::{block::Block, parameters::Network, serialization::ZcashSerialize as _};
use ztreamer_chain::{
    codec::{CompactBlockRecord, RANGE_SIZE},
    test_utils::grow_chain,
    types::RawIndexBlock,
};
use ztreamer_import::{
    fetch::{HttpSource, PeerSource},
    test_utils::{FileServer, SourceIndex},
};
use ztreamer_index::{
    index::{Index, SEAL_DEPTH, range_meta::VerifyState},
    test_utils::range_meta_row,
};
use ztreamer_protocol::{
    proto::{BlockId, Empty, compact_tx_streamer_client::CompactTxStreamerClient},
    replicate::{
        Empty as ReplicateEmpty, ExportInfo, GetRangeRequest, ListRangesRequest, RangeChunk,
        replicator_client::ReplicatorClient,
        replicator_server::{Replicator, ReplicatorServer},
    },
};
use ztreamer_remote::test_utils::{MockChain, MockNode, Reply};
use ztreamer_replicator::{ReplicatorService, SnapshotExport, snapshot_writer::SnapshotWriter};
use ztreamer_sync::head::ServingSnapshot;

use super::*;
use crate::{
    DaemonConfig, ReadinessConfig,
    launcher::Launcher,
    remote::RemoteNode,
    telemetry::{GrpcMetricsLayer, GrpcSpan},
    test_utils::{free_addr, latest_block_at, node_with_chain_name, remote_config, remote_mode},
};

/// The ranges of the snapshot: three epochs, the last with one range.
const RANGES: u32 = 21;

/// The sealed tip of the snapshot.
const SEALED: u32 = RANGES * RANGE_SIZE - 1;

/// The tip of the mock chain: the tail adds 20 blocks, and no range is sealed after the import.
const TIP: u32 = SEALED + 20 + SEAL_DEPTH;

/// The seed of the key that signs the snapshot.
const SEED: [u8; 32] = [7; 32];

/// A snapshot of the first [`RANGES`] ranges of a chain, signed with [`SEED`], on a local HTTP
/// server.
struct Snapshot {
    blocks: Vec<Block>,
    server: FileServer,
    _dir: TempDir,
}

impl Snapshot {
    /// The snapshot of a chain with its tip at [`TIP`].
    async fn new() -> Self {
        Self::with_tip(TIP).await
    }

    /// Fills an index with the blocks of a chain with its tip at `tip`, seals it through
    /// [`SEALED`], fills its `range_meta` rows, and exports it.
    async fn with_tip(tip: u32) -> Self {
        let mut blocks = Vec::new();
        grow_chain(&mut blocks, tip, 0);
        let records = Self::records(&blocks[..=usize::try_from(SEALED + 10).unwrap()]);
        let source = SourceIndex::with_range_meta(&records, SEALED).await.into_dir();
        let dir = tempfile::tempdir().unwrap();
        Self::export(source.path(), dir.path()).await;
        let server = FileServer::start(&dir.path().join("snapshot")).await;
        Self { blocks, server, _dir: dir }
    }

    /// Exports the mainnet index in `index` with [`SnapshotExport`] to `dir/snapshot`, signed
    /// with [`SEED`].
    async fn export(index: &Path, dir: &Path) {
        let (index, out) = (index.to_owned(), dir.join("snapshot"));
        let export = move || {
            let index = Index::open_existing(&index, 1 << 30).unwrap();
            let writer = SnapshotWriter::new(out, SigningKey::from_bytes(&SEED));
            SnapshotExport::run(&index, &Network::Mainnet, Utc::now(), &writer).unwrap();
        };
        tokio::task::spawn_blocking(export).await.unwrap();
    }

    /// The height of the tip of the chain.
    fn tip(&self) -> u32 {
        u32::try_from(self.blocks.len() - 1).unwrap()
    }

    /// The records of `blocks` from genesis, as the parser gives them.
    fn records(blocks: &[Block]) -> Vec<CompactBlockRecord> {
        SourceIndex::parse_records(blocks.iter().map(|block| {
            RawIndexBlock::from_bytes(block.zcash_serialize_to_vec().unwrap()).unwrap()
        }))
    }

    /// A mock node that serves the chain, and the tree states of empty pools at each block. A
    /// tree state request names a height (the attestor of the import) or a hash (the filler).
    async fn node(&self) -> (MockChain, MockNode) {
        let chain = MockChain::new(&self.blocks);
        let hashes: Vec<_> = self.blocks.iter().map(|block| block.hash()).collect();
        let serve = chain.clone();
        let node = MockNode::start(move |_, request| {
            if request.body["method"] != "z_gettreestate" {
                return serve.reply(request);
            }
            let block = request.body["params"][0].as_str().unwrap();
            let height = block.parse().ok().unwrap_or_else(|| {
                let at = hashes.iter().position(|hash| hash.to_string() == block).unwrap();
                u32::try_from(at).unwrap()
            });
            let empty = json!({ "commitments": {} });
            Reply::Result(json!({
                "hash": hashes[usize::try_from(height).unwrap()].to_string(),
                "height": height,
                "time": 0,
                "sapling": empty, "orchard": empty, "ironwood": empty,
            }))
        })
        .await;
        (chain, node)
    }

    /// True if a request to the snapshot server asked for a range file.
    fn fetched_a_range(&self) -> bool {
        self.fetched_ranges() > 0
    }

    /// The requests to the snapshot server for a range file.
    fn fetched_ranges(&self) -> usize {
        self.server.requests().iter().filter(|(path, _)| path.starts_with("ranges/")).count()
    }
}

/// The configuration of a replica of `snapshot` on the node at `url`, with a 1 GiB index in
/// `dir`.
fn config(dir: &TempDir, url: &str, snapshot: &Snapshot) -> DaemonConfig {
    let mut config = remote_config(dir.path(), url, &snapshot.server.base.to_string());
    config.index.map_size = NonZeroUsize::new(1 << 30).unwrap();
    config
}

/// The daemon of `config` until `signal`, with the snapshot key of `seed` in place of the
/// built-in key, and with no default cookie file.
async fn daemon(
    config: DaemonConfig,
    seed: [u8; 32],
    signal: impl Future<Output = Result<()>>,
) -> Result<()> {
    daemon_with_retry(config, seed, StartupRetry::default(), signal).await
}

/// As [`daemon`], with an explicit [`StartupRetry`] policy.
async fn daemon_with_retry(
    config: DaemonConfig,
    seed: [u8; 32],
    startup_retry: StartupRetry,
    signal: impl Future<Output = Result<()>>,
) -> Result<()> {
    let remote = remote_mode(&config);
    let replica = Replica {
        key: SigningKey::from_bytes(&seed).verification_key(),
        startup_retry,
        ..remote.replica()
    };
    let client = remote.client(Path::new("/nonexistent/zakura/.cookie")).unwrap();
    let node = RemoteNode::new(client, replica);
    Launcher::new(config, Server::builder().layer(GrpcSpan::layer()).layer(GrpcMetricsLayer::new()))
        .run(node, signal)
        .await
}

/// Runs the replica with no signal until it stops by itself, and gives the error. Asserts that
/// no range was fetched.
async fn refusal(snapshot: &Snapshot, url: &str, seed: [u8; 32]) -> eyre::Report {
    let dir = tempfile::tempdir().unwrap();
    let run = timeout(
        Duration::from_secs(30),
        daemon(config(&dir, url, snapshot), seed, future::pending()),
    );
    let error = run.await.expect("the replica stops by itself").unwrap_err();
    assert!(!snapshot.fetched_a_range(), "{error:?}");
    error
}

/// Runs a replica of `snapshot` on `node` with the index in `dir`, until it serves the tip of the
/// chain. Then stops it, and gives the tip that it served.
async fn serve_until_tip(dir: &TempDir, snapshot: &Snapshot, node: &MockNode) -> BlockId {
    serve_until(dir, snapshot, node, async |_| ()).await.0
}

/// Runs a replica of `snapshot` on `node` with the index in `dir`, until it serves the tip of the
/// chain and `served` returns. `served` gets the gRPC address of the replica. Then stops the
/// replica, and gives the tip that it served and the result of `served`.
async fn serve_until<T>(
    dir: &TempDir,
    snapshot: &Snapshot,
    node: &MockNode,
    served: impl AsyncFnOnce(SocketAddr) -> T,
) -> (BlockId, T) {
    serve_config_until(config(dir, &node.url().to_string(), snapshot), snapshot, served).await
}

/// As [`serve_until`], with the replica of `config` on a free gRPC port.
async fn serve_config_until<T>(
    mut config: DaemonConfig,
    snapshot: &Snapshot,
    served: impl AsyncFnOnce(SocketAddr) -> T,
) -> (BlockId, T) {
    let grpc = free_addr();
    config.servers.grpc_listen = grpc;
    let signal = CancellationToken::new();
    let received = signal.clone().cancelled_owned();
    let task = tokio::spawn(daemon(config, SEED, async move {
        received.await;
        Ok(())
    }));

    // The servers start after the import and the tail. The tip is ready after the first head
    // reconcile.
    let latest = latest_block_at(grpc, snapshot.tip(), Duration::from_secs(60)).await;
    let result = served(grpc).await;
    signal.cancel();
    timeout(Duration::from_secs(10), task).await.unwrap().unwrap().unwrap();
    (latest, result)
}

/// The services that the v1 reflection service of the gRPC server at `grpc` lists.
async fn reflected_services(grpc: SocketAddr) -> Vec<String> {
    let channel = Endpoint::from_shared(format!("http://{grpc}")).unwrap().connect().await.unwrap();
    let mut client = ServerReflectionClient::new(channel);
    let request = ServerReflectionRequest {
        host: String::new(),
        message_request: Some(MessageRequest::ListServices(String::new())),
    };
    let mut responses =
        client.server_reflection_info(tokio_stream::once(request)).await.unwrap().into_inner();
    let response = responses.message().await.unwrap().unwrap().message_response;
    let Some(MessageResponse::ListServicesResponse(list)) = response else {
        panic!("no list of services: {response:?}");
    };
    list.service.into_iter().map(|service| service.name).collect()
}

/// The start heights of the ranges that the Replicator at `grpc` lists, when it lists `count`
/// ranges. Polls every 50 ms, and panics after 30 s.
async fn listed_ranges(grpc: SocketAddr, count: usize) -> Vec<u32> {
    let poll = async {
        loop {
            let mut client = ReplicatorClient::connect(format!("http://{grpc}")).await.unwrap();
            let request = ListRangesRequest { from_start_height: 0 };
            let mut listed = client.list_ranges(request).await.unwrap().into_inner();
            let mut starts = Vec::new();
            while let Some(entry) = listed.message().await.unwrap() {
                starts.push(entry.start_height);
            }
            if starts.len() == count {
                return starts;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(Duration::from_secs(30), poll).await.expect("the Replicator lists the ranges")
}

/// A fresh replica imports the snapshot and follows the chain. `GetLightdInfo` reports the
/// version of the `getinfo` answer of the node. Health and server reflection share the listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_replica_imports_three_epochs_then_follows_the_chain() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let dir = tempfile::tempdir().unwrap();

    let (latest, (info, _health_watch)) = serve_until(&dir, &snapshot, &node, async |grpc| {
        let channel =
            Endpoint::from_shared(format!("http://{grpc}")).unwrap().connect().await.unwrap();
        let mut health = HealthClient::new(channel);
        let status = health.check(HealthCheckRequest { service: String::new() }).await.unwrap();
        assert_eq!(status.into_inner().status(), ServingStatus::Serving);
        let watch = health.watch(HealthCheckRequest { service: String::new() }).await.unwrap();
        let services = reflected_services(grpc).await;
        for service in ["cash.z.wallet.sdk.rpc.CompactTxStreamer", "ztreamer.replicate.Replicator"]
        {
            assert!(services.iter().any(|name| name == service), "{services:?}");
        }
        let mut client = CompactTxStreamerClient::connect(format!("http://{grpc}")).await.unwrap();
        // Keep a health Watch open through shutdown: it must not hold the daemon open.
        (client.get_lightd_info(Empty {}).await.unwrap().into_inner(), watch.into_inner())
    })
    .await;

    assert_eq!(latest.hash, snapshot.blocks.last().unwrap().hash().0);
    assert_eq!(info.zcashd_build, "v2.3.0+10.gc66d6ca.modified");
    assert_eq!(info.zcashd_subversion, "/Zebra:2.3.0/");
    let index = Index::open_existing(dir.path(), 1 << 30).unwrap();
    assert_eq!(index.state().unwrap().verified_through(), Some(SEALED));
    assert_eq!(range_meta_row(&index, 12_000).state, VerifyState::Verified);
}

/// The status of the standard gRPC health of the whole server at `grpc`.
async fn health_status(grpc: SocketAddr) -> ServingStatus {
    let channel = Endpoint::from_shared(format!("http://{grpc}")).unwrap().connect().await.unwrap();
    let request = HealthCheckRequest { service: String::new() };
    HealthClient::new(channel).check(request).await.unwrap().into_inner().status()
}

/// With the default `--max-tip-age`, a replica serves the tip of a chain of 2016, but its health
/// is `NOT_SERVING`: the tip is too old. A larger maximum age makes it `SERVING`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_with_an_old_tip_is_not_serving() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let url = node.url().to_string();
    for (max_tip_age, expected) in [
        (ReadinessConfig::default().max_tip_age, ServingStatus::NotServing),
        (Some(Duration::from_secs(u64::from(u32::MAX))), ServingStatus::Serving),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(&dir, &url, &snapshot);
        config.servers.readiness = ReadinessConfig { max_tip_age };
        let (latest, status) = serve_config_until(config, &snapshot, health_status).await;
        assert_eq!(latest.hash, snapshot.blocks.last().unwrap().hash().0);
        assert_eq!(status, expected);
    }
}

/// The tail seals two ranges after the import. The filler writes their rows from the node of
/// `--remote-rpc`. Then the Replicator lists all ranges, and a peer and `export-snapshot` of the
/// replica both give a manifest of all ranges that passes the epoch rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_fills_the_rows_of_the_ranges_that_the_tail_seals() {
    const TAIL_SEALED: u32 = SEALED + 2 * RANGE_SIZE;
    let snapshot = Snapshot::with_tip(TAIL_SEALED + 20 + SEAL_DEPTH).await;
    let (_chain, node) = snapshot.node().await;
    let dir = tempfile::tempdir().unwrap();

    let (_latest, (listed, peer)) = serve_until(&dir, &snapshot, &node, async |grpc| {
        let listed = listed_ranges(grpc, RANGES as usize + 2).await;
        let peer = PeerSource::connect(format!("http://{grpc}").parse().unwrap()).await.unwrap();
        (listed, peer.manifest().await.unwrap())
    })
    .await;

    assert_eq!(listed.last(), Some(&(TAIL_SEALED + 1 - RANGE_SIZE)));
    // The last imported range, 20,000, ends a short epoch of the snapshot only. The two tail
    // ranges continue that epoch, and the manifest of the peer closes it at the last tail range.
    assert_eq!(peer.sealed_through(), TAIL_SEALED);
    {
        let index = Index::open_existing(dir.path(), 1 << 30).unwrap();
        let imported = range_meta_row(&index, 20_000);
        let filled = range_meta_row(&index, TAIL_SEALED + 1 - RANGE_SIZE);
        assert!(!imported.entry.epoch_end);
        assert_eq!(filled.state, VerifyState::Verified);
        assert_eq!(filled.verified_by, imported.verified_by);
        // The tail ranges join the verified prefix, as the rows say.
        assert_eq!(index.state().unwrap().verified_through(), Some(TAIL_SEALED));
    }
    let out = tempfile::tempdir().unwrap();
    Snapshot::export(dir.path(), out.path()).await;
    let server = FileServer::start(&out.path().join("snapshot")).await;
    let key = SigningKey::from_bytes(&SEED).verification_key();
    let exported = HttpSource::new(server.base.clone(), key).unwrap().manifest().await.unwrap();
    assert_eq!(exported.sealed_through(), TAIL_SEALED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_index_only_replica_stops_after_the_import_and_the_tail() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&dir, &node.url().to_string(), &snapshot);
    config.sync.index_only = true;

    let run = timeout(Duration::from_secs(60), daemon(config, SEED, future::pending()));
    run.await.expect("the replica stops by itself").unwrap();

    let state = Index::open_existing(dir.path(), 1 << 30).unwrap().state().unwrap();
    assert_eq!(state.verified_through(), Some(SEALED));
    assert_eq!(state.durable_tip().map(|tip| tip.height), Some(TIP - SEAL_DEPTH));
}

/// As after the tail of an older manifest, with no `range_meta` row and with mutable rows: the
/// sealed tip is one range after the epoch end 9,999 of the snapshot, then exactly at it. The
/// import starts at the tip, and fetches only the ranges after it. The part of the epoch through
/// 19,999 keeps the epoch end of the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_that_the_tail_sealed_imports_the_ranges_after_its_tip() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    for sealed in [10_999, 9_999] {
        let blocks = &snapshot.blocks[..=usize::try_from(sealed + 10).unwrap()];
        let dir = SourceIndex::sealed(&Snapshot::records(blocks), sealed).into_dir();
        let fetched_before = snapshot.fetched_ranges();

        let latest = serve_until_tip(&dir, &snapshot, &node).await;

        assert_eq!(latest.hash, snapshot.blocks.last().unwrap().hash().0);
        let after_tip = usize::try_from(RANGES - (sealed + 1) / RANGE_SIZE).unwrap();
        assert_eq!(snapshot.fetched_ranges() - fetched_before, after_tip, "sealed {sealed}");
        let index = Index::open_existing(dir.path(), 1 << 30).unwrap();
        assert_eq!(index.state().unwrap().sealed_through(), Some(SEALED));
        let imported = range_meta_row(&index, SEALED + 1 - RANGE_SIZE);
        assert_eq!(imported.state, VerifyState::Verified);
        assert!(range_meta_row(&index, 19_000).entry.epoch_end, "sealed {sealed}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_refusal_stops_the_replica_before_a_range_fetch() {
    let snapshot = Snapshot::new().await;
    let (chain, node) = snapshot.node().await;
    let url = node.url().to_string();

    let error = refusal(&snapshot, &url, [8; 32]).await;
    assert_eq!(error.to_string(), "import the sealed ranges");
    assert!(error.chain().any(|cause| cause.to_string().contains("signature")), "{error:?}");

    // A node of the test chain gives the testnet index, and its genesis block is not the one
    // of testnet.
    let other = node_with_chain_name("test", &chain).await;
    let error = refusal(&snapshot, &other.url().to_string(), SEED).await;
    let genesis = |cause: &(dyn std::error::Error + 'static)| {
        cause.to_string().starts_with("remote zakura has genesis block")
    };
    assert!(error.chain().any(genesis), "{error:?}");
}

/// A source out of reach stops a replica with an empty index. A replica with a sealed index
/// continues from its sealed tip.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_out_of_reach_stops_only_an_empty_replica() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let url = node.url().to_string();
    let source = format!("http://{}/mainnet", free_addr());
    let fast_retry = StartupRetry {
        initial_wait: Duration::from_millis(5),
        max_wait: Duration::from_millis(20),
        ..StartupRetry::default()
    };
    let run = async |dir: &Path| {
        let mut config = remote_config(dir, &url, &source);
        config.index.map_size = NonZeroUsize::new(1 << 30).unwrap();
        config.sync.index_only = true;
        let run = timeout(
            Duration::from_secs(60),
            daemon_with_retry(config, SEED, fast_retry, future::pending()),
        );
        run.await.expect("the replica stops by itself")
    };
    let empty = tempfile::tempdir().unwrap();
    let error = run(empty.path()).await.unwrap_err();
    assert!(error.chain().any(|error| error.to_string().contains("HTTP request")), "{error:?}");

    let blocks = &snapshot.blocks[..=usize::try_from(9_999 + 10).unwrap()];
    let sealed = SourceIndex::sealed(&Snapshot::records(blocks), 9_999).into_dir();
    run(sealed.path()).await.unwrap();

    let state = Index::open_existing(sealed.path(), 1 << 30).unwrap().state().unwrap();
    assert_eq!(state.durable_tip().map(|tip| tip.height), Some(TIP - SEAL_DEPTH));
}

/// Starts a TCP proxy that drops the first `drop_connections` accepted connections immediately
/// and forwards subsequent connections to `upstream`. Returns the proxy address and the total
/// accepted connection count.
async fn flaky_tcp_proxy(
    upstream: SocketAddr,
    drop_connections: u32,
) -> (SocketAddr, Arc<AtomicU32>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let n = count.fetch_add(1, Ordering::Relaxed);
            if n < drop_connections {
                drop(client);
                continue;
            }
            tokio::spawn(async move {
                if let Ok(mut server) = TcpStream::connect(upstream).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    (addr, accepted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_replica_retries_transient_source_failures_then_imports() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let upstream: SocketAddr = snapshot.server.base.authority().unwrap().as_str().parse().unwrap();
    let (proxy_addr, accepted) = flaky_tcp_proxy(upstream, 2).await;

    let dir = tempfile::tempdir().unwrap();
    let mut config =
        remote_config(dir.path(), &node.url().to_string(), &format!("http://{proxy_addr}"));
    config.index.map_size = NonZeroUsize::new(1 << 30).unwrap();
    config.sync.index_only = true;
    let fast_retry = StartupRetry {
        initial_wait: Duration::from_millis(10),
        max_wait: Duration::from_millis(40),
        ..StartupRetry::default()
    };

    let run = timeout(
        Duration::from_secs(60),
        daemon_with_retry(config, SEED, fast_retry, future::pending()),
    );
    run.await.expect("the replica stops by itself").unwrap();

    assert!(accepted.load(Ordering::Relaxed) >= 3);
    let state = Index::open_existing(dir.path(), 1 << 30).unwrap().state().unwrap();
    assert_eq!(state.verified_through(), Some(SEALED));
}

#[tokio::test(start_paused = true)]
async fn fresh_connect_retries_transient_error_then_succeeds() {
    let key = SigningKey::from_bytes(&SEED).verification_key();
    let source: ReplicaSource = "127.0.0.1:9067".parse().unwrap();
    let replica = Replica::new(Some(source.clone()), Some(key));
    let shutdown = CancellationToken::new();
    let attempts = Arc::new(AtomicU32::new(0));
    let start = Instant::now();

    let result = replica
        .connect_with_retry(&source, None, &shutdown, || {
            let attempts = Arc::clone(&attempts);
            async move {
                let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                if attempt < 2 {
                    return Err(FetchError::Grpc(Status::unavailable("starting")));
                }
                let http = HttpSource::new("http://127.0.0.1:1".parse().unwrap(), key)?;
                Ok(Box::new(http) as Box<dyn RangeSource>)
            }
        })
        .await
        .unwrap();

    assert!(matches!(result, ControlFlow::Continue(Some(_))));
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    assert_eq!(start.elapsed(), Duration::from_millis(1_500));
}

#[tokio::test(start_paused = true)]
async fn fresh_connect_gives_up_after_retry_bound() {
    let key = SigningKey::from_bytes(&SEED).verification_key();
    let source: ReplicaSource = "127.0.0.1:9067".parse().unwrap();
    let replica = Replica::new(Some(source.clone()), Some(key));
    let shutdown = CancellationToken::new();
    let attempts = Arc::new(AtomicU32::new(0));
    let start = Instant::now();

    let error = replica
        .connect_with_retry(&source, None, &shutdown, || {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::Relaxed);
                Err(FetchError::Grpc(Status::unavailable("down")))
            }
        })
        .await
        .unwrap_err();

    assert!(error.to_string().contains("connect to 127.0.0.1:9067"), "{error:#}");
    assert_eq!(attempts.load(Ordering::Relaxed), StartupRetry::DEFAULT_MAX_RETRIES + 1);
    assert_eq!(start.elapsed(), Duration::from_millis(15_500));
}

#[tokio::test(start_paused = true)]
async fn fresh_connect_shutdown_during_backoff_returns_promptly() {
    let key = SigningKey::from_bytes(&SEED).verification_key();
    let source: ReplicaSource = "127.0.0.1:9067".parse().unwrap();
    let replica = Replica::new(Some(source.clone()), Some(key));
    let shutdown = CancellationToken::new();
    let first_failure = Arc::new(Notify::new());
    let attempts = Arc::new(AtomicU32::new(0));
    let start = Instant::now();

    let trigger = {
        let shutdown = shutdown.clone();
        let first_failure = Arc::clone(&first_failure);
        tokio::spawn(async move {
            first_failure.notified().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            shutdown.cancel();
        })
    };

    let result = replica
        .connect_with_retry(&source, None, &shutdown, || {
            let attempts = Arc::clone(&attempts);
            let first_failure = Arc::clone(&first_failure);
            async move {
                attempts.fetch_add(1, Ordering::Relaxed);
                first_failure.notify_one();
                Err(FetchError::Grpc(Status::unavailable("down")))
            }
        })
        .await
        .unwrap();

    trigger.await.unwrap();
    assert!(matches!(result, ControlFlow::Break(())));
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    assert_eq!(start.elapsed(), Duration::from_millis(100));
}

#[tokio::test(start_paused = true)]
async fn sealed_connect_skips_immediately_when_out_of_reach() {
    let key = SigningKey::from_bytes(&SEED).verification_key();
    let source: ReplicaSource = "127.0.0.1:9067".parse().unwrap();
    let replica = Replica::new(Some(source.clone()), Some(key));
    let shutdown = CancellationToken::new();

    for make_error in [
        || FetchError::Stalled,
        || FetchError::Grpc(Status::not_found("missing")),
        || FetchError::Grpc(Status::permission_denied("denied")),
        || FetchError::Grpc(Status::unimplemented("unsupported")),
    ] {
        let attempts = Arc::new(AtomicU32::new(0));
        let start = Instant::now();
        let result = replica
            .connect_with_retry(&source, Some(9_999), &shutdown, || {
                let attempts = Arc::clone(&attempts);
                let error = make_error();
                async move {
                    attempts.fetch_add(1, Ordering::Relaxed);
                    Err(error)
                }
            })
            .await
            .unwrap();

        assert!(matches!(result, ControlFlow::Continue(None)));
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

/// A Replicator peer that lists ranges normally from its inner [`ReplicatorService`] but refuses
/// every `GetRange` request with `NOT_FOUND`.
struct RefusingPeer(ReplicatorService);

#[tonic::async_trait]
impl Replicator for RefusingPeer {
    type ListRangesStream = <ReplicatorService as Replicator>::ListRangesStream;
    type GetRangeStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<RangeChunk, Status>> + Send>>;

    async fn get_export_info(
        &self,
        request: tonic::Request<ReplicateEmpty>,
    ) -> Result<tonic::Response<ExportInfo>, Status> {
        self.0.get_export_info(request).await
    }

    async fn list_ranges(
        &self,
        request: tonic::Request<ListRangesRequest>,
    ) -> Result<tonic::Response<Self::ListRangesStream>, Status> {
        self.0.list_ranges(request).await
    }

    async fn get_range(
        &self,
        _request: tonic::Request<GetRangeRequest>,
    ) -> Result<tonic::Response<Self::GetRangeStream>, Status> {
        Err(Status::not_found("range refused"))
    }
}

/// A peer that lists ranges and then refuses `GetRange` with `NOT_FOUND` must not prevent a
/// replica with an existing sealed tip from falling back to its node and catching up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_replica_skips_import_when_peer_refuses_get_range() {
    let snapshot = Snapshot::new().await;
    let (_chain, node) = snapshot.node().await;
    let peer_records =
        Snapshot::records(&snapshot.blocks[..=usize::try_from(SEALED + 10).unwrap()]);
    let peer_source = SourceIndex::with_range_meta(&peer_records, SEALED).await;
    let (_sender, snapshots) = watch::channel(ServingSnapshot::from(peer_source.state));
    let service =
        ReplicatorService::new(Arc::clone(&peer_source.index), snapshots, &Network::Mainnet);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let server = Server::builder().add_service(ReplicatorServer::new(RefusingPeer(service)));
    tokio::spawn(server.serve_with_incoming(TcpListenerStream::new(listener)));

    let blocks = &snapshot.blocks[..=usize::try_from(9_999 + 10).unwrap()];
    let sealed = SourceIndex::sealed(&Snapshot::records(blocks), 9_999).into_dir();
    let mut config = remote_config(sealed.path(), &node.url().to_string(), &peer_addr.to_string());
    config.index.map_size = NonZeroUsize::new(1 << 30).unwrap();
    config.sync.index_only = true;

    let run = timeout(Duration::from_secs(60), daemon(config, SEED, future::pending()));
    run.await.expect("the replica stops by itself").unwrap();

    let state = Index::open_existing(sealed.path(), 1 << 30).unwrap().state().unwrap();
    assert_eq!(state.durable_tip().map(|tip| tip.height), Some(TIP - SEAL_DEPTH));
}
