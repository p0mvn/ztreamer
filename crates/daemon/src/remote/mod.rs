//! The remote node: `ztreamerd` imports the sealed ranges of `--replicate-from` in the
//! historical stage, checked against the `--remote-rpc` zakura node. Then it reads the tail and
//! the head from that node over JSON-RPC. It starts no node in this process.

use std::{
    fmt,
    ops::ControlFlow,
    path::{Path, PathBuf},
    time::Duration,
};

use ed25519_zebra::VerificationKey;
use eyre::{Result, WrapErr, eyre};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zakura_chain::{
    block::Height,
    parameters::{
        Network, NetworkUpgrade,
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
    },
};
use zakura_rpc::client::GetBlockchainInfoResponse;
use ztreamer_index::index::range_meta::NodeId;
use ztreamer_remote::{
    Auth, NodeChain, NodeUrl, RemoteBackend, RemoteHeadSource, RemoteTailSource, RpcClient,
    RpcCode, RpcError, ZakuraClient,
};
use ztreamer_service::{CompactService, NodeVersion};

use crate::{
    lifecycle::TaskSet,
    node::{HistoricalSource, IndexTip, Node, NodeComponents, StageContext, Tail},
    replicate::{Replica, ReplicaSource},
};

/// The time between two `getblockchaininfo` calls while the remote node is not ready.
const READY_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum bytes of a formatted RPC error written into one readiness-poll log event.
const MAX_LOG_ERROR_BYTES: usize = 512;

/// The configuration of the remote mode: the `--remote-rpc` node, its credentials, and the
/// import of `--replicate-from` that the node attests.
#[derive(Clone, Debug)]
pub struct RemoteConfig {
    /// The JSON-RPC URL of the node, without credentials.
    url: NodeUrl,
    /// The credentials of `--remote-rpc-cookie` or of the URL. With `None`, a loopback URL uses
    /// the default cookie file of zakura if it exists.
    auth: Option<Auth>,
    /// The source of the import. `None` for the published snapshot of the network.
    replicate_from: Option<ReplicaSource>,
    /// The key of `--snapshot-key`. `None` for the built-in key.
    snapshot_key: Option<VerificationKey>,
}

impl RemoteConfig {
    /// The node at `url`, with the cookie file `cookie` or the credentials of the URL, and the
    /// import of `replicate_from`, or of the published snapshot of the network. Refuses a cookie
    /// file and credentials in the URL together.
    pub fn new(
        url: NodeUrl,
        cookie: Option<PathBuf>,
        replicate_from: Option<ReplicaSource>,
    ) -> Result<Self> {
        let auth = match (cookie, url.credentials()) {
            (Some(_), Some(_)) => {
                return Err(eyre!(
                    "use --remote-rpc-cookie or credentials in the --remote-rpc URL, not both"
                ));
            }
            (Some(cookie), None) => Some(Auth::Cookie(cookie)),
            (None, credentials) => credentials.cloned(),
        };
        Ok(Self { url, auth, replicate_from, snapshot_key: None })
    }

    /// Checks the snapshots with `key` in place of the built-in key.
    #[must_use]
    pub const fn with_snapshot_key(mut self, key: VerificationKey) -> Self {
        self.snapshot_key = Some(key);
        self
    }

    /// The node of this configuration with its import. The default cookie file is the one of a
    /// zakura with the default configuration. It reads the cookie file, but it does not call the
    /// node.
    pub(crate) fn node(&self) -> Result<RemoteNode> {
        let rpc = zakura_rpc::config::rpc::Config::default();
        let client = self.client(&rpc.cookie_dir.join(rpc.cookie_file_name))?;
        Ok(RemoteNode::new(client, self.replica()))
    }

    /// The import of `--replicate-from`.
    pub(crate) fn replica(&self) -> Replica {
        Replica::new(self.replicate_from.clone(), self.snapshot_key)
    }

    /// The client of the node, with `default_cookie` as the default cookie file.
    pub(crate) fn client(&self, default_cookie: &Path) -> Result<ZakuraClient> {
        let auth = self.auth(default_cookie);
        info!(?auth, "remote zakura credentials");
        let config = ZakuraClient::config(self.url.uri().clone()).with_auth(auth);
        let rpc = RpcClient::new(config).wrap_err("configure the --remote-rpc client")?;
        Ok(ZakuraClient::new(rpc))
    }

    /// The credentials for the node: `--remote-rpc-cookie`, else the credentials of the URL,
    /// else `default_cookie` when the URL is a loopback URL and the file exists, else none.
    ///
    /// The default cookie applies only to a loopback URL, because the cookie of a local zakura
    /// gives access to that node: ztreamerd must not send it to another host.
    fn auth(&self, default_cookie: &Path) -> Auth {
        match &self.auth {
            Some(auth) => auth.clone(),
            None if self.url.is_loopback() && default_cookie.is_file() => {
                Auth::Cookie(default_cookie.to_owned())
            }
            None => Auth::None,
        }
    }
}

/// A remote zakura node that replaces the embedded node, and the import that it attests.
///
/// A stop during the catch-up waits for the `getblock` calls in flight. When the node stalls,
/// each call can wait for its timeout and its retries, thus more than one minute.
#[derive(Clone, Debug)]
pub(crate) struct RemoteNode {
    client: ZakuraClient,
    /// The import of `--replicate-from`. It is the historical stage.
    replica: Replica,
    /// The network and the `getblockchaininfo` answer of [`Node::network`].
    chain: Option<(Network, GetBlockchainInfoResponse)>,
}

impl RemoteNode {
    /// The node behind `client`, with the import `replica`.
    pub(crate) const fn new(client: ZakuraClient, replica: Replica) -> Self {
        Self { client, replica, chain: None }
    }

    /// The node in `verified_by` of the `range_meta` rows that it answers: of the import, and of
    /// the filler. The URL has no credentials ([`NodeUrl`]). The version is empty: no call gives
    /// it.
    fn id(&self) -> NodeId {
        NodeId { url: self.client.rpc().url().to_string(), version: String::new() }
    }

    /// `getblockchaininfo`, sent again after [`READY_POLL_INTERVAL`] while the node fails with a
    /// retryable error ([`RpcError::is_retryable`]), including [`RpcCode::IN_WARMUP`], unreachable
    /// connections, stalls, closed connections, read errors, and transient HTTP statuses. It logs
    /// the first warm-up wait at `info`, the first other retryable failure at `warn`, and every
    /// further wait at `debug`, truncating the logged error to [`MAX_LOG_ERROR_BYTES`].
    /// Non-retryable errors return immediately. Breaks on shutdown.
    async fn blockchain_info_when_up(
        &self,
        shutdown: &CancellationToken,
    ) -> Result<ControlFlow<(), GetBlockchainInfoResponse>> {
        let (mut logged_warm_up, mut logged_retryable) = (false, false);
        loop {
            let Some(result) =
                shutdown.run_until_cancelled(self.client.get_blockchain_info()).await
            else {
                return Ok(ControlFlow::Break(()));
            };
            match result {
                Ok(info) => return Ok(ControlFlow::Continue(info)),
                Err(error) if error.rpc_code() == Some(RpcCode::IN_WARMUP) => {
                    let error = ShortError(&error);
                    if std::mem::replace(&mut logged_warm_up, true) {
                        debug!(%error, "remote zakura is still in warm-up");
                    } else {
                        info!(%error, "waiting for remote zakura to end its warm-up");
                    }
                }
                Err(error) if error.is_retryable() => {
                    let unsent = error.is_unsent();
                    let error = ShortError(&error);
                    if std::mem::replace(&mut logged_retryable, true) {
                        debug!(%error, "remote zakura is still not ready");
                    } else if unsent {
                        warn!(%error, "waiting for remote zakura to accept connections");
                    } else {
                        warn!(%error, "remote zakura call failed transiently; retrying");
                    }
                }
                Err(error) => {
                    return Err(error).wrap_err("read the chain of the remote zakura node");
                }
            }
            if shutdown.run_until_cancelled(tokio::time::sleep(READY_POLL_INTERVAL)).await.is_none()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
    }
}

impl Node for RemoteNode {
    type Components = RemoteComponents;

    /// Reads the network from the node. It waits while the node is out of reach, in warm-up, or
    /// failing transiently.
    async fn network(&mut self, shutdown: &CancellationToken) -> Result<ControlFlow<(), Network>> {
        let url = self.client.rpc().url();
        info!(host = url.host(), port = url.port_u16(), "using remote zakura");
        let ControlFlow::Continue(info) = self.blockchain_info_when_up(shutdown).await? else {
            return Ok(ControlFlow::Break(()));
        };
        let mut network = Network::try_from(NodeChain(info.chain()))?;
        if matches!(network, Network::Mainnet) {
            check_mainnet_nu8_height(&info)?;
        }
        if matches!(network, Network::Testnet(_)) {
            // Both Testnet and Regtest report `chain = "test"`. Only the genesis hash
            // distinguishes a Regtest node.
            let Some(genesis) =
                shutdown.run_until_cancelled(self.client.get_block_hash(Height(0))).await
            else {
                return Ok(ControlFlow::Break(()));
            };
            let genesis =
                genesis.wrap_err("read the genesis block hash of the remote zakura node")?;
            let regtest = Network::new_regtest(Default::default());
            if genesis.hash() == regtest.genesis_hash() {
                network = regtest_like_node(&info)?;
            } else if genesis.hash() == network.genesis_hash() {
                network = testnet_like_node(&info)?;
            }
        }
        info!(%network, "remote zakura network");
        self.chain = Some((network.clone(), info));
        Ok(ControlFlow::Continue(network))
    }

    /// No node runs in this process: it starts nothing, and the import of the historical stage
    /// checks the node.
    async fn boot(self, _: &TaskSet) -> Result<ControlFlow<(), RemoteComponents>> {
        let Self { client, replica, chain } = self;
        let (network, info) = chain.expect("the launcher reads the network before the boot");
        let node = Self::new(client, replica);
        Ok(ControlFlow::Continue(RemoteComponents { node, network, info }))
    }
}

/// The components of a booted remote node. All of them read the same node.
pub(crate) struct RemoteComponents {
    node: RemoteNode,
    /// The network of the node.
    network: Network,
    /// The `getblockchaininfo` answer of [`Node::network`].
    info: GetBlockchainInfoResponse,
}

impl NodeComponents for RemoteComponents {
    type Historical = ReplicaImport;
    type Finalized = RemoteTailSource;
    type Head = RemoteHeadSource;
    type Wallet = RemoteBackend;

    fn historical(&self) -> ReplicaImport {
        ReplicaImport { node: self.node.clone(), info: self.info.clone() }
    }

    /// The backend over the node. It refuses a node whose genesis block is not the one of the
    /// network.
    async fn wallet(&self) -> Result<RemoteBackend> {
        RemoteBackend::connect(self.node.client.clone(), self.network.clone())
            .await
            .wrap_err("connect to the remote zakura node")
    }

    /// Waits until the best block of the node is at or above `tip`. The first check uses the
    /// `getblockchaininfo` answer of [`Node::network`].
    async fn tail(
        &self,
        tip: IndexTip,
        shutdown: &CancellationToken,
    ) -> Result<ControlFlow<(), Tail<RemoteTailSource, RemoteHeadSource>>> {
        let mut info = self.info.clone();
        let mut logged = false;
        while !tip.is_reached_by(info.blocks().0) {
            let (best, index_tip) = (info.blocks().0, tip.height());
            if std::mem::replace(&mut logged, true) {
                debug!(best, index_tip, "remote zakura is still below the index tip");
            } else {
                info!(best, index_tip, "waiting for remote zakura to reach the index tip");
            }
            if shutdown.run_until_cancelled(tokio::time::sleep(READY_POLL_INTERVAL)).await.is_none()
            {
                return Ok(ControlFlow::Break(()));
            }
            let ControlFlow::Continue(next) = self.node.blockchain_info_when_up(shutdown).await?
            else {
                return Ok(ControlFlow::Break(()));
            };
            info = next;
        }
        info!(best = info.blocks().0, "remote zakura is ready");
        let client = &self.node.client;
        Ok(ControlFlow::Continue(Tail {
            finalized: RemoteTailSource::new(client.clone(), Handle::current()),
            head: RemoteHeadSource::new(client.clone()),
        }))
    }

    /// The `build` and the `subversion` of the `getinfo` answer of the node.
    async fn node_version(&self) -> Result<NodeVersion> {
        let info = self
            .node
            .client
            .get_info()
            .await
            .wrap_err("read the version of the remote zakura node")?;
        Ok(NodeVersion { build: info.build().clone(), subversion: info.subversion().clone() })
    }

    fn id(&self) -> NodeId {
        self.node.id()
    }

    /// The remote node serves no p2p peers: it does nothing.
    fn start_following(&self, _: &CompactService) -> Result<()> {
        Ok(())
    }
}

/// The historical source of the remote node: the import of `--replicate-from`, checked against
/// the node.
pub(crate) struct ReplicaImport {
    node: RemoteNode,
    /// The `getblockchaininfo` answer of [`Node::network`].
    info: GetBlockchainInfoResponse,
}

impl HistoricalSource for ReplicaImport {
    async fn fill(self, stage: &StageContext<'_>) -> Result<ControlFlow<()>> {
        let Self { node, info } = self;
        node.replica.import(&node.client, node.id(), &info, stage).await
    }
}

/// Displays an [`RpcError`] truncated to [`MAX_LOG_ERROR_BYTES`] on a UTF-8 boundary, so a remote
/// node cannot inflate readiness logs with an oversized error message.
struct ShortError<'a>(&'a RpcError);

impl fmt::Display for ShortError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.0.to_string();
        let end = text.floor_char_boundary(MAX_LOG_ERROR_BYTES);
        f.write_str(&text[..end])
    }
}

/// Refuses a Mainnet node whose NU8 activation height differs from the one built into this
/// daemon, also when only one of them has a height. The daemon serves Mainnet's consensus branch
/// IDs from its own heights, so a mismatch would give wallets the wrong branch ID from the lower
/// of the two heights on.
fn check_mainnet_nu8_height(info: &GetBlockchainInfoResponse) -> Result<()> {
    let node = info
        .upgrades()
        .values()
        .map(|upgrade| upgrade.into_parts())
        .find_map(|(upgrade, height, _)| (upgrade == NetworkUpgrade::Nu8).then_some(height));
    let built = NetworkUpgrade::Nu8.activation_height(&Network::Mainnet);
    if node == built {
        return Ok(());
    }
    let describe = |height: Option<Height>| height.map_or("none".to_owned(), |h| h.0.to_string());
    Err(eyre!(
        "the remote zakura node and this ztreamerd disagree on the Mainnet NU8 activation height \
         (node: {}, ztreamerd: {}); run a ztreamerd built with the node's Zakura release",
        describe(node),
        describe(built),
    ))
}

/// Regtest with the activation heights that `info` reports, so the daemon serves the node's
/// consensus branch IDs. Post-quantum outputs activate with NU8, so the reported NU8 height is
/// also the first height that can carry one.
fn regtest_like_node(info: &GetBlockchainInfoResponse) -> Result<Network> {
    let parameters = testnet::Parameters::new_regtest(RegtestParameters {
        activation_heights: node_heights(info),
        ..Default::default()
    })
    .wrap_err("build Regtest from the activation heights of the remote zakura node")?;
    Ok(Network::new_configured_testnet(parameters))
}

/// Public Testnet, or a fork of it when the node reports an activation height that public
/// Testnet does not have, such as a private NU8 fork. A fork keeps every public Testnet
/// parameter and takes the node's heights over them, so the daemon serves the fork's
/// consensus branch IDs and accepts its post-quantum outputs from NU8.
fn testnet_like_node(info: &GetBlockchainInfoResponse) -> Result<Network> {
    let public = Network::new_default_testnet();
    let forked = info.upgrades().values().any(|upgrade| {
        let (upgrade, height, _) = upgrade.into_parts();
        upgrade.activation_height(&public) != Some(height)
    });
    if !forked {
        return Ok(public);
    }
    testnet::Parameters::build()
        .with_network_name("TestnetFork")
        .and_then(|builder| builder.with_activation_height_overlay(node_heights(info)))
        .and_then(|builder| builder.to_network())
        .wrap_err("build a Testnet fork from the activation heights of the remote zakura node")
}

/// The activation heights that `info` reports.
fn node_heights(info: &GetBlockchainInfoResponse) -> ConfiguredActivationHeights {
    let mut heights = ConfiguredActivationHeights::default();
    for (upgrade, height, _) in info.upgrades().values().map(|upgrade| upgrade.into_parts()) {
        if let Some(field) = activation_height_mut(&mut heights, upgrade) {
            *field = Some(height.0);
        }
    }
    heights
}

/// The field of `heights` that holds the activation height of `upgrade`, if it has one.
const fn activation_height_mut(
    heights: &mut ConfiguredActivationHeights,
    upgrade: NetworkUpgrade,
) -> Option<&mut Option<u32>> {
    match upgrade {
        NetworkUpgrade::Overwinter => Some(&mut heights.overwinter),
        NetworkUpgrade::Sapling => Some(&mut heights.sapling),
        NetworkUpgrade::Blossom => Some(&mut heights.blossom),
        NetworkUpgrade::Heartwood => Some(&mut heights.heartwood),
        NetworkUpgrade::Canopy => Some(&mut heights.canopy),
        NetworkUpgrade::Nu5 => Some(&mut heights.nu5),
        NetworkUpgrade::Nu6 => Some(&mut heights.nu6),
        NetworkUpgrade::Nu6_1 => Some(&mut heights.nu6_1),
        NetworkUpgrade::Nu6_2 => Some(&mut heights.nu6_2),
        NetworkUpgrade::Nu6_3 => Some(&mut heights.nu6_3),
        NetworkUpgrade::Nu7 => Some(&mut heights.nu7),
        NetworkUpgrade::Nu8 => Some(&mut heights.nu8),
        NetworkUpgrade::Nu9 => Some(&mut heights.nu9),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
