//! Independent idle and total-lifetime timeout wrapper for response streams that hold a
//! [`WorkPermit`].
//!
//! A stalled client that stops reading without closing HTTP/2 will never poll the stream again, so
//! a poll-only deadline cannot reclaim its [`WorkPermit`]. [`idle_guarded_stream`] moves the inner
//! stream and permit into a spawned pull-driven driver task with an independent `tokio::time`
//! timer: if the consumer neither drops the stream nor requests the next item within
//! [`StreamTimeouts::idle`], or if an optional [`StreamTimeouts::max_duration`] expires even under
//! trickle reads, the driver emits `DEADLINE_EXCEEDED`, exits, and drops the stream and permit.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{sync::mpsc, time::Instant};
use tokio_stream::{Stream, StreamExt as _};
use tonic::Status;
use tracing::Instrument as _;

use super::{RpcStream, work_limit::WorkPermit};

/// Timeout bounds applied to a permit-holding response stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamTimeouts {
    /// Maximum no-progress interval between consecutive client pulls (or before the first pull).
    pub(crate) idle: Duration,
    /// Optional maximum total lifetime for the stream from creation, bounding slow-reading clients
    /// that reset [`Self::idle`] on every item.
    pub(crate) max_duration: Option<Duration>,
    /// Error message attached to `DEADLINE_EXCEEDED` when either bound expires.
    pub(crate) message: &'static str,
}

/// Wraps `stream` so `permit` is held until `stream` completes, the consumer drops the returned
/// stream, or `timeouts` expire (even if never polled). Items are pulled strictly on demand.
pub(crate) fn idle_guarded_stream<T, S>(
    stream: S,
    permit: WorkPermit,
    timeouts: StreamTimeouts,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    spawn_guarded(stream, permit, timeouts, false)
}

/// Like [`idle_guarded_stream`], but starts fetching the first item immediately so dropping the
/// stream before the first poll still cancels an in-flight lookup, while still timing out and
/// releasing `permit` if `timeouts` expire.
pub(crate) fn eager_idle_guarded_stream<T, S>(
    stream: S,
    permit: WorkPermit,
    timeouts: StreamTimeouts,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    spawn_guarded(stream, permit, timeouts, true)
}

fn spawn_guarded<T, S>(
    stream: S,
    permit: WorkPermit,
    timeouts: StreamTimeouts,
    prefetch_first: bool,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    let (pull_tx, mut pull_rx) = mpsc::channel::<()>(1);
    // Capacity 2: the pull protocol keeps at most one unconsumed data item in flight, so the
    // second slot is always free for a terminal `DEADLINE_EXCEEDED` error if a timeout fires
    // while transport backpressure leaves the previous item buffered.
    let (item_tx, item_rx) = mpsc::channel::<Result<T, Status>>(2);
    let max_deadline = timeouts.max_duration.map(|limit| Instant::now() + limit);

    let driver = async move {
        let _permit = permit;
        let mut stream = std::pin::pin!(stream);
        let mut prefetched = if prefetch_first {
            let fetched = match max_deadline {
                Some(deadline) => tokio::select! {
                    biased;
                    () = item_tx.closed() => return,
                    result = tokio::time::timeout_at(deadline, stream.next()) => match result {
                        Ok(item) => item,
                        Err(_elapsed) => {
                            let _ = item_tx.try_send(Err(Status::deadline_exceeded(timeouts.message)));
                            return;
                        }
                    },
                },
                None => tokio::select! {
                    biased;
                    () = item_tx.closed() => return,
                    item = stream.next() => item,
                },
            };
            Some(fetched)
        } else {
            None
        };
        loop {
            let pull_wait = match max_deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        let _ = item_tx.try_send(Err(Status::deadline_exceeded(timeouts.message)));
                        return;
                    }
                    timeouts.idle.min(remaining)
                }
                None => timeouts.idle,
            };
            let pulled = tokio::select! {
                biased;
                () = item_tx.closed() => return,
                result = tokio::time::timeout(pull_wait, pull_rx.recv()) => result,
            };
            match pulled {
                Ok(Some(())) => {}
                Ok(None) => return,
                Err(_elapsed) => {
                    let _ = item_tx.try_send(Err(Status::deadline_exceeded(timeouts.message)));
                    return;
                }
            }
            let next = match prefetched.take() {
                Some(item) => item,
                None => match max_deadline {
                    Some(deadline) => tokio::select! {
                        biased;
                        () = item_tx.closed() => return,
                        result = tokio::time::timeout_at(deadline, stream.next()) => match result {
                            Ok(item) => item,
                            Err(_elapsed) => {
                                let _ = item_tx.try_send(Err(Status::deadline_exceeded(timeouts.message)));
                                return;
                            }
                        },
                    },
                    None => tokio::select! {
                        biased;
                        () = item_tx.closed() => return,
                        item = stream.next() => item,
                    },
                },
            };
            match next {
                Some(item) => {
                    let is_err = item.is_err();
                    if item_tx.send(item).await.is_err() || is_err {
                        return;
                    }
                }
                None => return,
            }
        }
    };
    tokio::spawn(driver.in_current_span());

    Box::pin(IdleStream { pull: pull_tx, items: item_rx, requested: false })
}

struct IdleStream<T> {
    pull: mpsc::Sender<()>,
    items: mpsc::Receiver<Result<T, Status>>,
    requested: bool,
}

impl<T: Send + 'static> Stream for IdleStream<T> {
    type Item = Result<T, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match this.items.poll_recv(cx) {
                Poll::Ready(Some(item)) => {
                    this.requested = false;
                    return Poll::Ready(Some(item));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    if this.requested {
                        return Poll::Pending;
                    }
                    let _ = this.pull.try_send(());
                    this.requested = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use tokio::sync::oneshot;

    use super::*;
    use crate::compact::work_limit::{WorkClass, WorkLimit};

    #[tokio::test]
    async fn timeout_with_buffered_item_delivers_item_then_deadline_exceeded() {
        for (idle, max_duration) in [
            (Duration::from_millis(60), None),
            (Duration::from_secs(5), Some(Duration::from_millis(60))),
        ] {
            let limit = WorkLimit::new(WorkClass::Mempool, NonZeroUsize::new(1));
            let permit = limit.admit().await.unwrap();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let inner = futures_util::stream::unfold(Some(release_rx), |state| async move {
                match state {
                    Some(rx) => {
                        let _ = rx.await;
                        Some((Ok(1u32), None))
                    }
                    None => Some((Ok(2u32), None)),
                }
            });
            let mut guarded = idle_guarded_stream(
                inner,
                permit,
                StreamTimeouts { idle, max_duration, message: "timed out" },
            );

            // First poll requests item 1 and returns Pending while the inner stream waits.
            let polled = std::future::poll_fn(|cx| {
                Poll::Ready(Pin::new(&mut guarded).poll_next(cx).is_pending())
            })
            .await;
            assert!(polled);

            // Unblock item 1 so the driver enqueues it into `item_tx` without the consumer reading.
            release_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;

            // Let the timeout expire while item 1 still occupies slot 1 of `item_tx`.
            tokio::time::sleep(Duration::from_millis(90)).await;

            // The permit must already be released, and the stream must yield item 1, then
            // `DEADLINE_EXCEEDED`, then EOF (never a silent OK EOF after item 1).
            let reacquired =
                tokio::time::timeout(Duration::from_secs(1), limit.admit()).await.unwrap().unwrap();
            drop(reacquired);

            assert_eq!(guarded.next().await.unwrap().unwrap(), 1);
            let err = guarded.next().await.unwrap().unwrap_err();
            assert_eq!(err.code(), tonic::Code::DeadlineExceeded);
            assert!(guarded.next().await.is_none());
        }
    }
}
