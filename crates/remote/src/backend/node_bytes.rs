//! Values that the node sends in the Zcash serialization.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use zakura_chain::{
    block::Block,
    serialization::{ZcashDeserialize, ZcashDeserializeInto as _},
    transaction::Transaction,
};
use ztreamer_backend::BackendError;

use crate::methods::decode_hex;

/// Maximum concurrent blocking decode tasks spawned by one [`super::RemoteBackend`].
///
/// Acquiring a slot before [`tokio::task::spawn_blocking`] and moving the permit into the closure
/// keeps blocking decode concurrency bounded even when callers cancel awaiting RPC futures.
pub(crate) const DEFAULT_MAX_CONCURRENT_DECODES: usize = 64;

/// Maximum concurrent remote `getrawtransaction` fetches + decodes (up to 4 MiB hex each).
pub(crate) const DEFAULT_MAX_CONCURRENT_TX_FETCHES: usize = 32;

/// Maximum queued waiters behind active transaction fetch slots before rejecting with
/// [`BackendError::Unavailable`]. Waiters hold zero fetched bytes because they wait before
/// calling the node.
pub(crate) const DEFAULT_MAX_TX_FETCH_WAITERS: usize = 32;

/// Separate bounded admission budget for remote transaction fetches, acquired before the node
/// request and held through blocking decode.
///
/// Kept independent of `decode_slots` so callers cannot pull unbounded 4 MiB hex payloads into
/// memory while waiting on the decode semaphore.
#[derive(Clone, Debug)]
pub(crate) struct FetchBudget {
    slots: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
}

impl FetchBudget {
    pub(crate) fn new(active: usize, max_waiters: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(active)),
            waiters: Arc::new(Semaphore::new(max_waiters)),
        }
    }

    pub(crate) fn default_tx() -> Self {
        Self::new(DEFAULT_MAX_CONCURRENT_TX_FETCHES, DEFAULT_MAX_TX_FETCH_WAITERS)
    }

    /// Acquires one fetch slot, bounding queued waiters to `waiters` and failing immediately with
    /// [`BackendError::Unavailable`] when the waiter queue is full.
    pub(crate) async fn acquire(&self) -> Result<OwnedSemaphorePermit, BackendError> {
        match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(permit) => return Ok(permit),
            Err(TryAcquireError::Closed) => {
                return Err(BackendError::Unavailable(
                    "remote transaction fetch pool is closed".into(),
                ));
            }
            Err(TryAcquireError::NoPermits) => {}
        }
        let _waiter = match Arc::clone(&self.waiters).try_acquire_owned() {
            Ok(waiter) => waiter,
            Err(TryAcquireError::Closed) => {
                return Err(BackendError::Unavailable(
                    "remote transaction fetch pool is closed".into(),
                ));
            }
            Err(TryAcquireError::NoPermits) => {
                return Err(BackendError::Unavailable(
                    "remote transaction fetch queue is full".into(),
                ));
            }
        };
        Arc::clone(&self.slots).acquire_owned().await.map_err(|_| {
            BackendError::Unavailable("remote transaction fetch pool is closed".into())
        })
    }
}

/// Runs a CPU-bound decode closure on Tokio's blocking pool under the caller's tracing span while
/// holding a permit from `slots` until the closure finishes, even if the awaiting future is
/// cancelled.
pub(crate) async fn spawn_bounded_decode<F, T>(
    slots: &Arc<Semaphore>,
    work: F,
) -> Result<T, BackendError>
where
    F: FnOnce() -> Result<T, BackendError> + Send + 'static,
    T: Send + 'static,
{
    let permit = Arc::clone(slots)
        .acquire_owned()
        .await
        .map_err(|_| BackendError::Unavailable("remote decode pool is closed".into()))?;
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        span.in_scope(work)
    })
    .await
    .map_err(|error| BackendError::Unavailable(format!("decode task failed: {error}")))?
}

/// A value that the node sends in the Zcash serialization: a block or a transaction.
pub(crate) trait FromNodeBytes: ZcashDeserialize + Send + 'static {
    /// The name of the value in errors.
    const WHAT: &'static str;

    /// Decodes hex with SIMD [`const_hex::decode`] and deserializes on a blocking thread, because
    /// a large block or transaction can use milliseconds of CPU time. The thread runs in the
    /// tracing span of the caller and retains a `slots` permit until decoding finishes.
    fn from_node_hex(
        hex: String,
        slots: &Arc<Semaphore>,
    ) -> impl Future<Output = Result<Self, BackendError>> + Send {
        Self::from_node_hex_with_guard(hex, slots, None)
    }

    /// Like [`Self::from_node_hex`], moving `guard` into the blocking decode task so an external
    /// fetch permit stays held until the hex buffer is decoded and dropped, even on cancellation.
    fn from_node_hex_with_guard(
        hex: String,
        slots: &Arc<Semaphore>,
        guard: Option<OwnedSemaphorePermit>,
    ) -> impl Future<Output = Result<Self, BackendError>> + Send {
        let slots = Arc::clone(slots);
        async move {
            spawn_bounded_decode(&slots, move || {
                let _guard = guard;
                let bytes = decode_hex(&hex).map_err(|error| {
                    BackendError::Unexpected(format!(
                        "remote zakura sent bad {} hex: {error}",
                        Self::WHAT
                    ))
                })?;
                bytes.zcash_deserialize_into::<Self>().map_err(|error| {
                    BackendError::Unexpected(format!(
                        "remote zakura sent a bad {}: {error}",
                        Self::WHAT
                    ))
                })
            })
            .await
        }
    }
}

impl FromNodeBytes for Block {
    const WHAT: &'static str = "block";
}

impl FromNodeBytes for Transaction {
    const WHAT: &'static str = "transaction";
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, mpsc},
        time::Duration,
    };

    use tokio::sync::{Semaphore, oneshot};

    use super::spawn_bounded_decode;

    #[tokio::test]
    async fn cancelled_decode_holds_slot_until_blocking_task_finishes() {
        let slots = Arc::new(Semaphore::new(1));
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let task = tokio::spawn({
            let slots = Arc::clone(&slots);
            async move {
                spawn_bounded_decode(&slots, move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                })
                .await
            }
        });

        // Wait until the blocking decode has started, then cancel the awaiting task.
        tokio::time::timeout(Duration::from_secs(2), started_rx).await.unwrap().unwrap();
        task.abort();
        let _ = task.await;

        // The single slot must remain held while the blocking task is still running.
        assert_eq!(slots.available_permits(), 0);
        let second = tokio::time::timeout(
            Duration::from_millis(50),
            spawn_bounded_decode(&slots, || Ok(42usize)),
        )
        .await;
        assert!(second.is_err(), "new decode must wait while cancelled decode still runs");

        // Releasing the blocking closure frees the slot for the next decode.
        release_tx.send(()).unwrap();
        let value = tokio::time::timeout(
            Duration::from_secs(2),
            spawn_bounded_decode(&slots, || Ok(42usize)),
        )
        .await
        .expect("slot should be released when blocking decode finishes")
        .unwrap();
        assert_eq!(value, 42);
    }
}
