//! Independent idle timeout wrapper for transparent-address response streams.
//!
//! A stalled client that stops reading without closing HTTP/2 will never poll the stream again, so
//! a poll-only deadline cannot reclaim its [`WorkPermit`]. [`idle_guarded_stream`] moves the inner
//! stream and permit into a spawned pull-driven driver task with an independent `tokio::time`
//! timer: if the consumer neither drops the stream nor requests the next item within
//! `idle_timeout`, the driver emits `DEADLINE_EXCEEDED`, exits, and drops the stream and permit.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::sync::mpsc;
use tokio_stream::{Stream, StreamExt as _};
use tonic::Status;
use tracing::Instrument as _;

use super::super::{RpcStream, work_limit::WorkPermit};

/// Default no-progress idle timeout for transparent-address response streams (`GetTaddressTxids`,
/// `GetTaddressTransactions`, and `GetAddressUtxosStream`).
pub const DEFAULT_ADDRESS_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Wraps `stream` so `permit` is held until `stream` completes, the consumer drops the returned
/// stream, or no poll progress occurs for `idle_timeout` (even if never polled). Items are pulled
/// strictly on demand.
pub(crate) fn idle_guarded_stream<T, S>(
    stream: S,
    permit: WorkPermit,
    idle_timeout: Duration,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    spawn_guarded(stream, permit, idle_timeout, false)
}

/// Like [`idle_guarded_stream`], but starts fetching the first item immediately so dropping the
/// stream before the first poll still cancels an in-flight lookup, while still timing out and
/// releasing `permit` if the client never polls within `idle_timeout`.
pub(crate) fn eager_idle_guarded_stream<T, S>(
    stream: S,
    permit: WorkPermit,
    idle_timeout: Duration,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    spawn_guarded(stream, permit, idle_timeout, true)
}

fn spawn_guarded<T, S>(
    stream: S,
    permit: WorkPermit,
    idle_timeout: Duration,
    prefetch_first: bool,
) -> RpcStream<T>
where
    T: Send + 'static,
    S: Stream<Item = Result<T, Status>> + Send + 'static,
{
    let (pull_tx, mut pull_rx) = mpsc::channel::<()>(1);
    let (item_tx, item_rx) = mpsc::channel::<Result<T, Status>>(1);

    let driver = async move {
        let _permit = permit;
        let mut stream = std::pin::pin!(stream);
        let mut prefetched = if prefetch_first {
            tokio::select! {
                biased;
                () = item_tx.closed() => return,
                item = stream.next() => Some(item),
            }
        } else {
            None
        };
        loop {
            let pulled = tokio::select! {
                biased;
                () = item_tx.closed() => return,
                result = tokio::time::timeout(idle_timeout, pull_rx.recv()) => result,
            };
            match pulled {
                Ok(Some(())) => {}
                Ok(None) => return,
                Err(_elapsed) => {
                    let _ = item_tx.try_send(Err(Status::deadline_exceeded(
                        "address stream timed out waiting for client progress",
                    )));
                    return;
                }
            }
            let next = match prefetched.take() {
                Some(item) => item,
                None => tokio::select! {
                    biased;
                    () = item_tx.closed() => return,
                    item = stream.next() => item,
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
