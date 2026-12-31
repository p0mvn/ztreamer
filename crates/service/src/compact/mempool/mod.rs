//! Mempool requests: submitting transactions, streaming the mempool, and compact mempool
//! transactions.

mod cache;

use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures_util::stream;
use prost::Message as _;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tracing::Instrument as _;
use zakura_chain::transaction;
use ztreamer_backend::{Rejection, Submission};
use ztreamer_protocol::proto;

pub(crate) use self::cache::MempoolCache;
use self::cache::MempoolSnapshot;
use super::{
    CompactService, RpcStream, ensure_tip_ready,
    idle::{StreamTimeouts, idle_guarded_stream},
    work_limit::{WorkClass, WorkPermit},
};
use crate::project::{PoolSelection, compact_one_mempool_tx, excluded_txids};

/// Default no-progress idle timeout for `GetMempoolTx` response streams.
pub const DEFAULT_MEMPOOL_TX_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum total lifetime for one `GetMempoolTx` response stream, preventing slow-reading
/// clients that trickle one transaction per idle window from pinning `WorkClass::Mempool` slots
/// indefinitely.
pub const DEFAULT_MEMPOOL_TX_STREAM_MAX_DURATION: Duration = Duration::from_secs(60);

const MEMPOOL_STREAM_IDLE_TIMEOUT_MESSAGE: &str =
    "mempool stream timed out waiting for client progress";

/// Encoded-byte target for one lazily projected `GetMempoolTx` batch. Always projects at least one
/// matching transaction so a slow client retains bounded per-stream memory rather than the entire
/// mempool.
const MEMPOOL_CHUNK_TARGET_BYTES: usize = 64 * 1024;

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
        // Project only the first small byte-bounded chunk (including suffix-exclusion lookup)
        // inside `spawn_blocking` so async workers never run synchronous mempool sorting/parsing,
        // empty responses release their permit immediately, and parse errors surface before
        // opening the stream.
        let exclude_txid_suffixes = request.exclude_txid_suffixes;
        let (first_batch, next_index, excluded) = project_first_mempool_chunk(
            &permit,
            Arc::clone(&snapshot),
            exclude_txid_suffixes,
            pools,
        )
        .await?;
        if first_batch.is_empty() {
            return Ok(Box::pin(tokio_stream::iter(std::iter::empty())));
        }
        let exhausted = next_index >= snapshot.transactions.len();
        let state = LazyMempoolState {
            snapshot: (!exhausted).then_some(snapshot),
            excluded,
            next_index,
            pools,
            buffered: VecDeque::from(first_batch),
            permit: permit.clone(),
            failed: false,
        };
        let inner = stream::unfold(state, |mut state| async move {
            loop {
                if let Some(tx) = state.buffered.pop_front() {
                    return Some((Ok(tx), state));
                }
                let snapshot = state.snapshot.as_ref()?;
                if state.failed || state.next_index >= snapshot.transactions.len() {
                    return None;
                }
                match project_mempool_chunk(
                    &state.permit,
                    Arc::clone(snapshot),
                    Arc::clone(&state.excluded),
                    state.next_index,
                    state.pools,
                )
                .await
                {
                    Ok((batch, next_index)) => {
                        state.next_index = next_index;
                        if next_index >= snapshot.transactions.len() {
                            state.snapshot = None;
                        }
                        state.buffered = VecDeque::from(batch);
                    }
                    Err(status) => {
                        state.failed = true;
                        state.snapshot = None;
                        return Some((Err(status), state));
                    }
                }
            }
        });
        Ok(idle_guarded_stream(
            inner,
            permit,
            StreamTimeouts {
                idle: self.mempool_tx_stream_idle_timeout,
                max_duration: Some(self.mempool_tx_stream_max_duration),
                message: MEMPOOL_STREAM_IDLE_TIMEOUT_MESSAGE,
            },
        ))
    }
}

struct LazyMempoolState {
    snapshot: Option<Arc<MempoolSnapshot>>,
    excluded: Arc<HashSet<transaction::Hash>>,
    next_index: usize,
    pools: PoolSelection,
    buffered: VecDeque<proto::CompactTx>,
    permit: WorkPermit,
    failed: bool,
}

async fn project_first_mempool_chunk(
    permit: &WorkPermit,
    snapshot: Arc<MempoolSnapshot>,
    exclude_txid_suffixes: Vec<Vec<u8>>,
    pools: PoolSelection,
) -> Result<(Vec<proto::CompactTx>, usize, Arc<HashSet<transaction::Hash>>), Status> {
    permit
        .spawn_blocking(move || {
            let excluded = Arc::new(excluded_txids(
                snapshot.transactions.iter().map(|entry| entry.txid),
                &exclude_txid_suffixes,
            ));
            let (batch, next_index) = project_mempool_slice(&snapshot, &excluded, 0, pools)?;
            Ok((batch, next_index, excluded))
        })
        .await
        .map_err(|error| Status::internal(format!("mempool conversion failed: {error}")))?
}

async fn project_mempool_chunk(
    permit: &WorkPermit,
    snapshot: Arc<MempoolSnapshot>,
    excluded: Arc<HashSet<transaction::Hash>>,
    start_index: usize,
    pools: PoolSelection,
) -> Result<(Vec<proto::CompactTx>, usize), Status> {
    permit
        .spawn_blocking(move || project_mempool_slice(&snapshot, &excluded, start_index, pools))
        .await
        .map_err(|error| Status::internal(format!("mempool conversion failed: {error}")))?
}

fn project_mempool_slice(
    snapshot: &MempoolSnapshot,
    excluded: &HashSet<transaction::Hash>,
    start_index: usize,
    pools: PoolSelection,
) -> Result<(Vec<proto::CompactTx>, usize), Status> {
    let mut batch = Vec::new();
    let mut bytes = 0usize;
    let mut index = start_index;
    while index < snapshot.transactions.len() {
        let entry = &snapshot.transactions[index];
        index += 1;
        if excluded.contains(&entry.txid) {
            continue;
        }
        if let Some(tx) = compact_one_mempool_tx(&entry.raw, entry.txid, pools)? {
            bytes = bytes.saturating_add(tx.encoded_len());
            batch.push(tx);
            if bytes >= MEMPOOL_CHUNK_TARGET_BYTES {
                break;
            }
        }
    }
    Ok((batch, index))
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

#[cfg(test)]
mod tests;
