//! Receiver history from full blocks on a single compact-index chain.

use std::collections::HashSet;

use tokio::sync::mpsc;
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use tonic::Status;
use tracing::Instrument;
use zakura_chain::{
    block, serialization::ZcashSerialize, transaction::Transaction, transparent::OutPoint,
};
use ztreamer_backend::PqLock;
use ztreamer_chain::codec::RecordHeader;
use ztreamer_protocol::{RpcStream, proto};

use crate::CompactService;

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
        // The index streams linked headers under its existing range concurrency limit.
        // Fetch each full block by that hash, including when the node is ahead of the index.
        let mut headers = self.range_as::<RecordHeader, _>(range, Ok).await?;
        let backend = self.backend.clone();
        let (sender, receiver) = mpsc::channel(1);
        let producer = async move {
            let scan = async {
                let mut unspent = HashSet::new();
                let mut last = None;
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
        drop(client);
        server.stop().await;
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
