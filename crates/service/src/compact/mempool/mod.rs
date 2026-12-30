//! Mempool requests: submitting transactions, streaming the mempool, and compact mempool
//! transactions.

mod cache;

use std::{collections::HashSet, time::Duration};

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tracing::Instrument as _;
use ztreamer_backend::{Rejection, Submission};
use ztreamer_protocol::proto;

pub(crate) use self::cache::MempoolCache;
use self::cache::MempoolSnapshot;
use super::{
    CompactService, RpcStream, ensure_tip_ready, idle::idle_guarded_stream, work_limit::WorkClass,
};

/// Default no-progress idle timeout for `GetMempoolTx` response streams.
pub const DEFAULT_MEMPOOL_TX_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const MEMPOOL_STREAM_IDLE_TIMEOUT_MESSAGE: &str =
    "mempool stream timed out waiting for client progress";
use crate::project::{PoolSelection, compact_mempool_tx_slices};

/// The largest raw transaction that `SendTransaction` takes, in bytes.
///
/// A transaction cannot be larger than a block, so a larger one can never be mined. Thus the
/// service refuses it before it parses it, as `lightwalletd` does since GHSA-6ppp-r2gc-9q6v.
pub(crate) const MAX_RAW_TRANSACTION_BYTES: usize = 2_000_000;

impl CompactService {
    /// Submits a raw transaction to the node, as `lightwalletd` does.
    ///
    /// Empty data and data over [`MAX_RAW_TRANSACTION_BYTES`] fail with `INVALID_ARGUMENT` before
    /// acquiring a [`WorkClass::SendTransaction`] slot. Accepted requests acquire a slot and
    /// forward the raw bytes to [`ztreamer_backend::StateBackend::submit_raw_transaction`]: an accepted transaction
    /// returns code 0 and its txid, a remote node rejection returns the node's
    /// `sendrawtransaction` code and message, and the default embedded deserialization error
    /// returns [`RPC_DESERIALIZATION_ERROR`](ztreamer_backend::RPC_DESERIALIZATION_ERROR) and the
    /// parse error.
    pub(crate) async fn send_transaction(
        &self,
        request: proto::RawTransaction,
    ) -> Result<proto::SendResponse, Status> {
        if request.data.is_empty() {
            return Err(Status::invalid_argument("bad transaction data"));
        }
        if request.data.len() > MAX_RAW_TRANSACTION_BYTES {
            return Err(Status::invalid_argument(format!(
                "transaction is too large: {} bytes (limit {MAX_RAW_TRANSACTION_BYTES})",
                request.data.len()
            )));
        }
        let _permit = self.work_limit(WorkClass::SendTransaction).admit().await?;
        Ok(send_response(self.backend.submit_raw_transaction(&request.data).await?))
    }

    pub(crate) async fn mempool_stream(&self) -> Result<RpcStream<proto::RawTransaction>, Status> {
        let mut snapshots = self.subscribe();
        let tip = {
            let snapshot = snapshots.borrow();
            ensure_tip_ready(&snapshot)?;
            snapshot.visible_tip
        };
        let (mut current, mut feed) = self.mempool.subscribe(tip).await?;
        let (sender, receiver) = mpsc::channel(1);
        let producer = async move {
            // The stream ends when the head follower publishes a new visible tip. While the head
            // is stale or in deep reorg recovery, no new tip comes. Thus the stream fails.
            let tip_changed = async move {
                let snapshot = snapshots
                    .wait_for(|snapshot| {
                        snapshot.visible_tip != tip || ensure_tip_ready(snapshot).is_err()
                    })
                    .await
                    .map_err(|_| Status::unavailable("the service stopped"))?;
                ensure_tip_ready(&snapshot)
            };
            tokio::pin!(tip_changed);
            let mut seen = HashSet::new();
            loop {
                for entry in &current.transactions {
                    if !seen.insert(entry.id) {
                        continue;
                    }
                    let transaction = proto::RawTransaction { data: entry.raw.clone(), height: 0 };
                    tokio::select! {
                        biased;
                        changed = &mut tip_changed => {
                            drop(feed);
                            if let Err(status) = changed {
                                let _ = sender.send(Err(status)).await;
                            }
                            return;
                        }
                        result = sender.send(Ok(transaction)) => {
                            if result.is_err() {
                                return;
                            }
                        }
                    }
                }

                current = tokio::select! {
                    biased;
                    changed = &mut tip_changed => {
                        drop(feed);
                        if let Err(status) = changed {
                            let _ = sender.send(Err(status)).await;
                        }
                        return;
                    }
                    // Stop when the client closes the stream. An idle stream sends nothing, thus
                    // no send can find the closed channel.
                    () = sender.closed() => return,
                    next = feed.next_snapshot(current.generation) => match next {
                        Ok(snapshot) => snapshot,
                        Err(status) => {
                            drop(feed);
                            let _ = sender.send(Err(status)).await;
                            return;
                        }
                    },
                };
            }
        };
        tokio::spawn(producer.in_current_span());
        Ok(Box::pin(ReceiverStream::new(receiver)))
    }

    pub(crate) async fn mempool_tx(
        &self,
        request: proto::GetMempoolTxRequest,
    ) -> Result<RpcStream<proto::CompactTx>, Status> {
        let pools = PoolSelection::from_mempool_request(
            &request.pool_types,
            self.pq_compact_support,
            self.effective_ironwood_payload_support(&self.snapshot()),
        )?;
        let permit = self.work_limit(WorkClass::Mempool).admit().await?;
        let snapshot = self.mempool.snapshot().await?;
        if snapshot.transactions.is_empty() {
            return Ok(Box::pin(tokio_stream::iter(std::iter::empty())));
        }
        // Keep the permit across blocking conversion (even if this future is cancelled) and hold
        // it for the returned stream so concurrent materialized mempool responses stay bounded,
        // while the idle timeout reclaims slots from stalled clients.
        let compact = permit
            .spawn_blocking(move || {
                mempool_compact(&snapshot, pools, &request.exclude_txid_suffixes)
            })
            .await
            .map_err(|error| Status::internal(format!("mempool conversion failed: {error}")))??;
        if compact.is_empty() {
            return Ok(Box::pin(tokio_stream::iter(std::iter::empty())));
        }
        Ok(idle_guarded_stream(
            tokio_stream::iter(compact.into_iter().map(Ok)),
            permit,
            self.mempool_tx_stream_idle_timeout,
            MEMPOOL_STREAM_IDLE_TIMEOUT_MESSAGE,
        ))
    }
}

/// The `SendResponse` for the answer of the node: code 0 and the txid, or the code and the
/// message of a rejection.
fn send_response(submission: Submission) -> proto::SendResponse {
    match submission {
        Submission::Accepted(txid) => {
            proto::SendResponse { error_code: 0, error_message: txid.to_string() }
        }
        Submission::Rejected(Rejection { code, message }) => {
            tracing::debug!(code, %message, "the node rejected a transaction");
            proto::SendResponse { error_code: code, error_message: message }
        }
    }
}

fn mempool_compact(
    snapshot: &MempoolSnapshot,
    pools: PoolSelection,
    exclude_txid_suffixes: &[Vec<u8>],
) -> Result<Vec<proto::CompactTx>, Status> {
    let entries: Vec<(&[u8], _)> =
        snapshot.transactions.iter().map(|entry| (entry.raw.as_slice(), entry.txid)).collect();
    compact_mempool_tx_slices(&entries, pools, exclude_txid_suffixes)
}

#[cfg(test)]
mod tests;
