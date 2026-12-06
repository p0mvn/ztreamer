//! Receiver history on a single compact-index chain: the node's address index below a short tail,
//! then full blocks in the tail.

use std::{collections::HashSet, ops::RangeInclusive};

use tokio::sync::mpsc;
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tonic::Status;
use tracing::Instrument;
use zakura_chain::{
    block, serialization::ZcashSerialize, transaction::Transaction, transparent::OutPoint,
};
use ztreamer_backend::{PqLock, StateBackend, TransparentAddress};
use ztreamer_chain::codec::RecordHeader;
use ztreamer_protocol::{RpcStream, proto};

use crate::CompactService;

/// Blocks at the end of a range that are scanned by hash. Rows below them come from the node's
/// address index, which can only disagree with the requested chain if the node reorganizes deeper
/// than this, twice, between the two boundary checks.
const SCANNED_TAIL: u32 = 100;

impl CompactService {
    pub(crate) async fn pq_receiver_history(
        &self,
        request: proto::PqReceiverHistoryRequest,
    ) -> Result<RpcStream<proto::RawTransaction>, Status> {
        if !self.supports_pq_receiver_history() {
            return Err(Status::unimplemented(
                "PQ receiver history is unavailable on this backend",
            ));
        }
        let receiver =
            request.receiver.ok_or_else(|| Status::invalid_argument("missing receiver"))?;
        let lock = u8::try_from(receiver.format)
            .ok()
            .zip(u8::try_from(receiver.scheme).ok())
            .and_then(|(format, scheme)| {
                PqLock::new(format, scheme, receiver.commitment.try_into().ok()?)
            })
            .ok_or_else(|| Status::invalid_argument("invalid or unsupported PQ receiver"))?;
        let mut range = request.range.ok_or_else(|| Status::invalid_argument("missing range"))?;
        let end = range.end.as_mut().ok_or_else(|| Status::invalid_argument("missing end"))?;
        let end_hash = block::Hash(
            end.hash
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("a 32-byte end hash is required"))?,
        );
        end.hash.clear();
        let (start, end) = super::range_heights(&range)?;
        if start > end || !range.pool_types.is_empty() {
            return Err(Status::invalid_argument("expected an ascending, unfiltered range"));
        }
        let tail_start = start.max(end.saturating_sub(SCANNED_TAIL - 1));
        let indexed =
            (start < tail_start).then(|| block::Height(start)..=block::Height(tail_start - 1));
        // The walk starts at the last indexed height, so its first header is the boundary that
        // the tail is linked to.
        range.start = Some(proto::BlockId {
            height: u64::from(indexed.as_ref().map_or(start, |heights| heights.end().0)),
            hash: vec![],
        });
        // The index streams linked headers under its existing range concurrency limit.
        // Fetch each full block by that hash, including when the node is ahead of the index.
        // A pinned end above this server's tip is a chain change the client retries.
        let mut headers = self.range_as::<RecordHeader, _>(range, Ok).await.map_err(|status| {
            if status.code() == tonic::Code::OutOfRange {
                Status::aborted(status.message())
            } else {
                status
            }
        })?;
        let backend = self.backend.clone();
        let (sender, receiver) = mpsc::channel(1);
        let producer = async move {
            let scan = async {
                let mut unspent = HashSet::new();
                let mut last = None;
                if let Some(heights) = indexed {
                    let boundary =
                        headers.next().await.transpose()?.ok_or_else(|| {
                            Status::aborted("Bonsai history boundary is unavailable")
                        })?;
                    indexed_rows(&*backend, &sender, lock, heights, boundary.hash, &mut unspent)
                        .await?;
                }
                while let Some(header) = headers.next().await.transpose()? {
                    if header.height == end && header.hash != end_hash {
                        return Err(Status::aborted("Bonsai history end block changed"));
                    }
                    let full = backend
                        .block(header.hash)
                        .await?
                        .ok_or_else(|| Status::aborted("Bonsai history block is unavailable"))?;
                    if full.hash() != header.hash {
                        return Err(Status::data_loss("node returned a different block"));
                    }
                    for tx in full.view().transactions() {
                        if touches_receiver(tx, lock, &mut unspent)? {
                            let data = tx
                                .zcash_serialize_to_vec()
                                .map_err(|error| Status::internal(error.to_string()))?;
                            let row =
                                proto::RawTransaction { height: u64::from(header.height), data };
                            if sender.send(Ok(row)).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                    last = Some((header.height, header.hash));
                }
                check_end(last, end, end_hash)
            };
            tokio::select! {
                () = sender.closed() => {},
                result = scan => if let Err(error) = result {
                    let _ = sender.send(Err(error)).await;
                },
            }
        };
        tokio::spawn(producer.in_current_span());
        Ok(Box::pin(ReceiverStream::new(receiver)))
    }
}

/// Sends the rows in `heights` from the node's address index, in chain order, and leaves the
/// receiver's unspent coins in `unspent`. The client keeps rows only if the stream ends without an
/// error, so rows sent before an abort are safe. Aborts unless the node's block at the end of `heights` is
/// `boundary` both before and after the read, and every indexed transaction is mined in `heights`.
async fn indexed_rows(
    backend: &dyn StateBackend,
    sender: &mpsc::Sender<Result<proto::RawTransaction, Status>>,
    lock: PqLock,
    heights: RangeInclusive<block::Height>,
    boundary: block::Hash,
    unspent: &mut HashSet<OutPoint>,
) -> Result<(), Status> {
    check_boundary(backend, *heights.end(), boundary).await?;
    let address = TransparentAddress::pq(&backend.network(), lock);
    for id in backend.address_transaction_ids(address, heights.clone()).await? {
        let mined = backend
            .transaction(id)
            .await?
            .filter(|mined| heights.contains(&mined.height))
            .ok_or_else(|| Status::aborted("Bonsai history transaction left the indexed range"))?;
        // The index also lists spends of coins created before the range, which the reply omits.
        if touches_receiver(&mined.transaction, lock, unspent)? {
            let data = mined
                .transaction
                .zcash_serialize_to_vec()
                .map_err(|error| Status::internal(error.to_string()))?;
            let row = proto::RawTransaction { height: u64::from(mined.height.0), data };
            if sender.send(Ok(row)).await.is_err() {
                // The client went away; the caller stops on `sender.closed()`.
                return Ok(());
            }
        }
    }
    check_boundary(backend, *heights.end(), boundary).await
}

/// Aborts unless the node's best-chain block at `height` is `hash`.
async fn check_boundary(
    backend: &dyn StateBackend,
    height: block::Height,
    hash: block::Hash,
) -> Result<(), Status> {
    match backend.block_at_height(height).await? {
        Some(block) if block.hash() == hash => Ok(()),
        _ => Err(Status::aborted("Bonsai history chain changed below the scanned tail")),
    }
}

fn check_end(
    last: Option<(u32, block::Hash)>,
    height: u32,
    hash: block::Hash,
) -> Result<(), Status> {
    if last == Some((height, hash)) {
        Ok(())
    } else {
        Err(Status::aborted("Bonsai history did not reach the requested end block"))
    }
}

fn touches_receiver(
    tx: &Transaction,
    lock: PqLock,
    unspent: &mut HashSet<OutPoint>,
) -> Result<bool, Status> {
    let mut touched = false;
    let txid = std::cell::OnceCell::new();
    for input in tx.pq_inputs() {
        touched |= unspent.remove(&input.outpoint);
    }
    for (index, coin) in tx.pq_outputs().iter().enumerate() {
        if coin.lock.parameters.format() == lock.format
            && coin.lock.parameters.scheme() == lock.scheme
            && coin.lock.commitment == lock.commitment
        {
            let index = u32::try_from(tx.outputs().len() + index)
                .map_err(|_| Status::data_loss("invalid Bonsai output index"))?;
            unspent.insert(OutPoint { hash: *txid.get_or_init(|| tx.hash()), index });
            touched = true;
        }
    }
    Ok(touched)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payments() -> (PqLock, Transaction, Transaction, OutPoint) {
        use zakura_chain::{
            parameters::NetworkUpgrade,
            transaction::{LockTime, v7::V7Fields},
            transparent,
        };

        let lock = PqLock::new(0, 1, [1; 32]).unwrap();
        let coin = |commitment| transparent::PqOutput {
            value: 1u64.try_into().unwrap(),
            lock: transparent::PqLock { parameters: transparent::PqParameters::Bonsai, commitment },
        };
        let transaction = |fields| Transaction::V7 {
            network_upgrade: NetworkUpgrade::Nu8,
            lock_time: LockTime::unlocked(),
            expiry_height: block::Height(500),
            inputs: vec![],
            outputs: vec![transparent::Output {
                value: 1u64.try_into().unwrap(),
                lock_script: transparent::Script::new(&[]),
            }],
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: None,
            v7_fields: Box::new(fields),
        };
        let receive = transaction(V7Fields {
            pq_outputs: vec![coin([2; 32]), coin(lock.commitment)],
            ..Default::default()
        });
        let point = OutPoint { hash: receive.hash(), index: 2 };
        let spend = transaction(V7Fields {
            pq_inputs: vec![transparent::PqInput {
                outpoint: point,
                sequence: u32::MAX,
                unlock_script: transparent::Script::new(&[]),
            }],
            ..Default::default()
        });
        (lock, receive, spend, point)
    }

    #[test]
    fn tracks_matching_outputs_after_legacy_outputs_and_their_later_spends() {
        let (lock, receive, spend, point) = sample_payments();
        let mut coins = HashSet::new();
        assert!(touches_receiver(&receive, lock, &mut coins).unwrap());
        assert_eq!(coins, HashSet::from([point]));
        assert!(touches_receiver(&spend, lock, &mut coins).unwrap());
        assert!(coins.is_empty());
        assert!(!touches_receiver(&spend, lock, &mut coins).unwrap());
    }

    #[tokio::test]
    async fn rpc_serves_only_the_pinned_chain_even_when_the_node_is_ahead() {
        use crate::test_utils::{EphemeralService, LocalServer, NodeBlocks, range};
        use std::sync::Arc;
        use ztreamer_chain::{
            codec::TreeSizes, parser::parse_block, test_utils::grow_chain, types::RawIndexBlock,
        };
        use ztreamer_protocol::proto::compact_tx_streamer_client::CompactTxStreamerClient;

        let (lock, receive, spend, _) = sample_payments();
        let receipt = receive.zcash_serialize_to_vec().unwrap();
        let payment = spend.zcash_serialize_to_vec().unwrap();
        let mut chain = vec![];
        grow_chain(&mut chain, 3, 0);
        chain[1].transactions.push(Arc::new(receive));
        chain[2].transactions.push(Arc::new(spend));

        let records: Vec<_> = chain[..3]
            .iter()
            .map(|block| {
                parse_block(&RawIndexBlock::try_from(block).unwrap())
                    .unwrap()
                    .into_record(TreeSizes::default())
                    .unwrap()
            })
            .collect();
        let pin = chain[2].hash();
        let node =
            chain.into_iter().fold(NodeBlocks::default().with_pq_addresses(), |node, block| {
                node.with_block(Arc::new(block), Default::default())
            });
        let ctx = EphemeralService::with_backend(&records, None, node).await;
        let server = LocalServer::serve(ctx.service.clone()).await;
        let mut client = CompactTxStreamerClient::connect(server.endpoint.clone()).await.unwrap();
        let info = client.get_lightd_info(proto::Empty {}).await.unwrap().into_inner();
        assert!(info.pq_receiver_history_support);
        let request = |lock: PqLock, hash: block::Hash| {
            let mut range = range(1, 2);
            range.end.as_mut().unwrap().hash = hash.0.to_vec();
            proto::PqReceiverHistoryRequest {
                receiver: Some(proto::PqOutputData {
                    format: u32::from(lock.format),
                    scheme: u32::from(lock.scheme),
                    commitment: lock.commitment.to_vec(),
                }),
                range: Some(range),
            }
        };
        let mut rows =
            client.get_pq_receiver_history(request(lock, pin)).await.unwrap().into_inner();
        for (height, data) in [(1, receipt), (2, payment)] {
            assert_eq!(rows.message().await.unwrap(), Some(proto::RawTransaction { height, data }));
        }
        assert!(rows.message().await.unwrap().is_none());
        let unused = PqLock::new(0, 1, [3; 32]).unwrap();
        let mut empty =
            client.get_pq_receiver_history(request(unused, pin)).await.unwrap().into_inner();
        assert!(empty.message().await.unwrap().is_none());
        // A hash from another chain at the same height must never produce a successful EOF.
        let mut other_chain = vec![];
        grow_chain(&mut other_chain, 2, 1);
        let wrong = other_chain[2].hash();
        let mut stale =
            client.get_pq_receiver_history(request(unused, wrong)).await.unwrap().into_inner();
        assert_eq!(stale.message().await.unwrap_err().code(), tonic::Code::Aborted);
        // A pin above this server's tip, say from another server, is a chain change.
        let mut ahead = request(unused, pin);
        ahead.range.as_mut().unwrap().end.as_mut().unwrap().height = 3;
        let error = client.get_pq_receiver_history(ahead).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Aborted);
        drop(client);
        server.stop().await;
    }

    /// A v7 transaction that spends `inputs` and pays one Bonsai output to each commitment.
    /// `salt` keeps otherwise equal transactions distinct.
    fn bonsai_tx(inputs: Vec<OutPoint>, outputs: Vec<[u8; 32]>, salt: u32) -> Transaction {
        use zakura_chain::{
            parameters::NetworkUpgrade,
            transaction::{LockTime, v7::V7Fields},
            transparent,
        };
        Transaction::V7 {
            network_upgrade: NetworkUpgrade::Nu8,
            lock_time: LockTime::unlocked(),
            expiry_height: block::Height(1000 + salt),
            inputs: vec![],
            outputs: vec![],
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: None,
            v7_fields: Box::new(V7Fields {
                pq_inputs: inputs
                    .into_iter()
                    .map(|outpoint| transparent::PqInput {
                        outpoint,
                        sequence: u32::MAX,
                        unlock_script: transparent::Script::new(&[]),
                    })
                    .collect(),
                pq_outputs: outputs
                    .into_iter()
                    .map(|commitment| transparent::PqOutput {
                        value: 1u64.try_into().unwrap(),
                        lock: transparent::PqLock {
                            parameters: transparent::PqParameters::Bonsai,
                            commitment,
                        },
                    })
                    .collect(),
                ..Default::default()
            }),
        }
    }

    /// A 160-block chain with Bonsai payments to `[1; 32]` on both sides of the scanned tail of
    /// a range that ends at 159, and the node and index that serve it.
    struct LongChain {
        chain: Vec<zakura_chain::block::Block>,
        lock: PqLock,
    }

    impl LongChain {
        fn new() -> Self {
            use std::sync::Arc;
            let lock = PqLock::new(0, 1, [1; 32]).unwrap();
            let point = |tx: &Transaction| OutPoint { hash: tx.hash(), index: 0 };
            let mut chain = vec![];
            ztreamer_chain::test_utils::grow_chain(&mut chain, 159, 0);
            let early = bonsai_tx(vec![], vec![lock.commitment], 1);
            let late_spend = bonsai_tx(vec![point(&early)], vec![[2; 32]], 2);
            let short = bonsai_tx(vec![], vec![lock.commitment], 3);
            let short_spend = bonsai_tx(vec![point(&short)], vec![], 4);
            let other = bonsai_tx(vec![], vec![[2; 32]], 5);
            // Spends and pays the lock in one transaction.
            let tail = bonsai_tx(vec![], vec![lock.commitment], 6);
            let both = bonsai_tx(vec![point(&tail)], vec![lock.commitment], 7);
            for (height, tx) in [
                (5, early),
                (10, other),
                (20, short),
                (40, short_spend),
                (130, late_spend),
                (150, tail),
                (155, both),
            ] {
                chain[height].transactions.push(Arc::new(tx));
            }
            Self { chain, lock }
        }

        /// The rows of the full-block scan that served every range before the index prefix.
        fn scanned(&self, start: u32, end: u32) -> Vec<proto::RawTransaction> {
            let mut unspent = HashSet::new();
            let mut rows = vec![];
            for block in &self.chain[start as usize..=end as usize] {
                for tx in &block.transactions {
                    if touches_receiver(tx, self.lock, &mut unspent).unwrap() {
                        rows.push(proto::RawTransaction {
                            height: u64::from(block.coinbase_height().unwrap().0),
                            data: tx.zcash_serialize_to_vec().unwrap(),
                        });
                    }
                }
            }
            rows
        }

        /// A service over this chain whose node is `node`, built from the chain's blocks.
        async fn serve(
            &self,
            node: impl FnOnce(crate::test_utils::NodeBlocks) -> crate::test_utils::NodeBlocks,
        ) -> crate::test_utils::EphemeralService {
            use crate::test_utils::{EphemeralService, NodeBlocks};
            use std::sync::Arc;
            use ztreamer_chain::{codec::TreeSizes, parser::parse_block, types::RawIndexBlock};

            let records: Vec<_> = self
                .chain
                .iter()
                .map(|block| {
                    parse_block(&RawIndexBlock::try_from(block).unwrap())
                        .unwrap()
                        .into_record(TreeSizes::default())
                        .unwrap()
                })
                .collect();
            let blocks = self
                .chain
                .iter()
                .cloned()
                .fold(NodeBlocks::default().with_pq_addresses(), |node, block| {
                    node.with_block(Arc::new(block), Default::default())
                });
            EphemeralService::with_backend(&records, None, node(blocks)).await
        }

        /// The reply of `service` to a history request for `start..=end` pinned to this chain.
        async fn history(
            &self,
            service: &CompactService,
            start: u32,
            end: u32,
        ) -> Result<Vec<proto::RawTransaction>, Status> {
            let mut range = crate::test_utils::range(start, end);
            range.end.as_mut().unwrap().hash = self.chain[end as usize].hash().0.to_vec();
            let request = proto::PqReceiverHistoryRequest {
                receiver: Some(proto::PqOutputData {
                    format: u32::from(self.lock.format),
                    scheme: u32::from(self.lock.scheme),
                    commitment: self.lock.commitment.to_vec(),
                }),
                range: Some(range),
            };
            service.pq_receiver_history(request).await?.collect().await
        }
    }

    #[tokio::test]
    async fn indexed_prefix_and_scanned_tail_match_a_full_scan() {
        let chain = LongChain::new();
        let ctx = chain.serve(|node| node).await;
        // The receipts at 5 and 20 are before 21..=159, so their spends are left out. The
        // receipt at 5 is in the indexed prefix of 1..=159 and its spend at 130 is in the tail.
        for (start, end, heights) in [
            (1, 159, Some(&[5, 20, 40, 130, 150, 155][..])),
            (5, 159, None),
            (6, 159, None),
            (21, 159, Some(&[150, 155][..])),
            (41, 159, None),
            (59, 159, None),
            (60, 159, None),
            (61, 159, None),
            (131, 159, None),
            (151, 159, None),
            (159, 159, None),
            (1, 130, None),
            (21, 130, None),
            (1, 99, None),
            (1, 100, None),
            (1, 101, None),
        ] {
            let rows = chain.history(&ctx.service, start, end).await.unwrap();
            assert_eq!(rows, chain.scanned(start, end), "range {start}..={end}");
            if let Some(heights) = heights {
                assert_eq!(rows.iter().map(|row| row.height).collect::<Vec<_>>(), heights);
            }
        }
    }

    #[tokio::test]
    async fn a_different_node_block_at_the_boundary_aborts() {
        use std::sync::Arc;
        let chain = LongChain::new();
        let mut fork = vec![];
        ztreamer_chain::test_utils::grow_chain(&mut fork, 59, 1);
        let replaced = Arc::new(fork.pop().unwrap());
        let ctx = chain.serve(|node| node.with_block(replaced, Default::default())).await;
        let error = chain.history(&ctx.service, 1, 159).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Aborted);
    }

    #[tokio::test]
    async fn an_indexed_transaction_outside_the_prefix_aborts() {
        let chain = LongChain::new();
        // The receipt at 150 is in the scanned tail, so an index that lists it for 1..=59 is
        // out of step with the node.
        let tail = chain.chain[150].transactions.last().unwrap().hash();
        let ctx = chain.serve(|node| node.with_listed_pq_transactions(vec![tail])).await;
        let error = chain.history(&ctx.service, 1, 159).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Aborted);
    }

    #[test]
    fn completion_requires_the_requested_chain_even_without_matches() {
        let pin = block::Hash([1; 32]);
        assert!(check_end(Some((500, pin)), 500, pin).is_ok());
        for last in [None, Some((499, pin)), Some((500, block::Hash([2; 32])))] {
            assert_eq!(check_end(last, 500, pin).unwrap_err().code(), tonic::Code::Aborted);
        }
    }
}
