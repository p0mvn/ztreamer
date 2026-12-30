//! Tower layer recording per-method gRPC Prometheus metrics (`go-grpc-prometheus` v1.2.0 format).
//!
//! Kept separate from [`GrpcSpan`](super::GrpcSpan) so Prometheus metrics do not couple to tracing
//! filters or span lifetimes. Every request records `grpc_server_started_total` and increments
//! `ztreamer.grpc.in_flight` on entry, then records `grpc_server_handled_total`, observes
//! `grpc_server_handling_seconds`, and decrements `ztreamer.grpc.in_flight` exactly once when the
//! response body completes (or is dropped on client cancellation, recorded as `Canceled`).
//!
//! Unrecognized request paths collapse to `grpc_type="unknown"`, `grpc_service="unknown"`,
//! `grpc_method="unknown"` so arbitrary paths cannot explode metric cardinality.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
};

use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use tonic::Code;
use tower_layer::Layer;
use tower_service::Service;

use crate::metrics::{GrpcCallGuard, GrpcMethod};

const COMPACT_SERVICE: &str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
const RECOVERY_SERVICE: &str = "ztreamer.recovery.Recovery";
const REPLICATOR_SERVICE: &str = "ztreamer.replicate.Replicator";
const HEALTH_SERVICE: &str = "grpc.health.v1.Health";
const REFLECTION_V1_SERVICE: &str = "grpc.reflection.v1.ServerReflection";
const REFLECTION_V1ALPHA_SERVICE: &str = "grpc.reflection.v1alpha.ServerReflection";

const TYPE_UNARY: &str = "unary";
const TYPE_CLIENT_STREAM: &str = "client_stream";
const TYPE_SERVER_STREAM: &str = "server_stream";
const TYPE_BIDI_STREAM: &str = "bidi_stream";

/// Tower [`Layer`] that records `go-grpc-prometheus`-compatible per-method metrics for gRPC
/// services.
#[derive(Clone, Copy, Debug, Default)]
pub struct GrpcMetricsLayer;

impl GrpcMetricsLayer {
    /// Creates a new gRPC metrics layer.
    pub const fn new() -> Self {
        Self
    }
}

impl<S> Layer<S> for GrpcMetricsLayer {
    type Service = GrpcMetricsService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcMetricsService { inner }
    }
}

/// Tower [`Service`] wrapper installed by [`GrpcMetricsLayer`].
#[derive(Clone, Debug)]
pub struct GrpcMetricsService<S> {
    inner: S,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for GrpcMetricsService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: Body,
{
    type Response = Response<MetricsBody<ResBody>>;
    type Error = S::Error;
    type Future = MetricsFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let method = classify_method(request.uri().path());
        let guard = GrpcCallGuard::start(method);
        MetricsFuture { inner: self.inner.call(request), guard: Some(guard) }
    }
}

pin_project! {
    /// Response future returned by [`GrpcMetricsService`].
    #[derive(Debug)]
    pub struct MetricsFuture<F> {
        #[pin]
        inner: F,
        guard: Option<GrpcCallGuard>,
    }
}

impl<F, ResBody, E> Future for MetricsFuture<F>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
    ResBody: Body,
{
    type Output = Result<Response<MetricsBody<ResBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match ready!(this.inner.poll(cx)) {
            Ok(response) => {
                let header_status = grpc_status_from_headers(response.headers());
                let http_error = response.status() != StatusCode::OK;
                let mut guard = this.guard.take();
                if response.body().is_end_stream()
                    && let Some(call) = guard.take()
                {
                    let code =
                        header_status.unwrap_or(if http_error { Code::Unknown } else { Code::Ok });
                    call.finish(code);
                }
                let state = BodyGuard { call: guard, status: header_status, http_error };
                Poll::Ready(Ok(response.map(|inner| MetricsBody { inner, state })))
            }
            Err(error) => {
                if let Some(call) = this.guard.take() {
                    call.finish(Code::Unknown);
                }
                Poll::Ready(Err(error))
            }
        }
    }
}

pin_project! {
    /// Response body wrapper that observes terminal gRPC trailers and records completion when the
    /// body ends or drops.
    #[derive(Debug)]
    pub struct MetricsBody<B> {
        #[pin]
        inner: B,
        state: BodyGuard,
    }
}

impl<B: Body> Body for MetricsBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match ready!(this.inner.as_mut().poll_frame(cx)) {
            Some(Ok(frame)) => {
                if let Some(trailers) = frame.trailers_ref() {
                    this.state.record_trailers(trailers);
                }
                if this.inner.is_end_stream() {
                    this.state.finish_clean();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(error)) => {
                this.state.finish_error();
                Poll::Ready(Some(Err(error)))
            }
            None => {
                this.state.finish_clean();
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Non-pinned body completion state whose [`Drop`] guarantees every started call records once.
#[derive(Debug)]
struct BodyGuard {
    call: Option<GrpcCallGuard>,
    status: Option<Code>,
    http_error: bool,
}

impl BodyGuard {
    fn record_trailers(&mut self, trailers: &HeaderMap) {
        if let Some(code) = grpc_status_from_headers(trailers) {
            self.status = Some(code);
        }
    }

    fn finish_clean(&mut self) {
        if let Some(call) = self.call.take() {
            let code =
                self.status.unwrap_or(if self.http_error { Code::Unknown } else { Code::Ok });
            call.finish(code);
        }
    }

    fn finish_error(&mut self) {
        if let Some(call) = self.call.take() {
            call.finish(self.status.unwrap_or(Code::Unknown));
        }
    }
}

impl Drop for BodyGuard {
    fn drop(&mut self) {
        if let Some(call) = self.call.take() {
            // Preserve any status already received in trailers-only headers or trailers; otherwise
            // the stream ended prematurely (client cancellation or transport reset).
            call.finish(self.status.unwrap_or(Code::Cancelled));
        }
    }
}

fn grpc_status_from_headers(headers: &HeaderMap) -> Option<Code> {
    headers
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i32>().ok())
        .map(Code::from_i32)
}

/// Maps a gRPC HTTP/2 `:path` to its static `(grpc_type, grpc_service, grpc_method)` labels.
/// Any unrecognized path collapses to [`GrpcMethod::UNKNOWN`].
fn classify_method(path: &str) -> GrpcMethod {
    const fn method(
        grpc_type: &'static str,
        grpc_service: &'static str,
        grpc_method: &'static str,
    ) -> GrpcMethod {
        GrpcMethod { grpc_type, grpc_service, grpc_method }
    }

    match path {
        // cash.z.wallet.sdk.rpc.CompactTxStreamer
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetLatestBlock")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetBlock")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockNullifiers" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetBlockNullifiers")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetBlockRange")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRangeNullifiers" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetBlockRangeNullifiers")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetTransaction")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "SendTransaction")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetTaddressTxids")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetTaddressTransactions")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalance" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetTaddressBalance")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalanceStream" => {
            method(TYPE_CLIENT_STREAM, COMPACT_SERVICE, "GetTaddressBalanceStream")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolTx" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetMempoolTx")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetMempoolStream")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetTreeState")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestTreeState" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetLatestTreeState")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetSubtreeRoots" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetSubtreeRoots")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxos" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetAddressUtxos")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxosStream" => {
            method(TYPE_SERVER_STREAM, COMPACT_SERVICE, "GetAddressUtxosStream")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetLightdInfo")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetStandardFee" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "GetStandardFee")
        }
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/Ping" => {
            method(TYPE_UNARY, COMPACT_SERVICE, "Ping")
        }
        // ztreamer.recovery.Recovery
        "/ztreamer.recovery.Recovery/GetRecoveryTreeState" => {
            method(TYPE_UNARY, RECOVERY_SERVICE, "GetRecoveryTreeState")
        }
        "/ztreamer.recovery.Recovery/GetRecoverySectionRoots" => {
            method(TYPE_SERVER_STREAM, RECOVERY_SERVICE, "GetRecoverySectionRoots")
        }
        // ztreamer.replicate.Replicator
        "/ztreamer.replicate.Replicator/GetExportInfo" => {
            method(TYPE_UNARY, REPLICATOR_SERVICE, "GetExportInfo")
        }
        "/ztreamer.replicate.Replicator/ListRanges" => {
            method(TYPE_SERVER_STREAM, REPLICATOR_SERVICE, "ListRanges")
        }
        "/ztreamer.replicate.Replicator/GetRange" => {
            method(TYPE_SERVER_STREAM, REPLICATOR_SERVICE, "GetRange")
        }
        // grpc.health.v1.Health
        "/grpc.health.v1.Health/Check" => method(TYPE_UNARY, HEALTH_SERVICE, "Check"),
        "/grpc.health.v1.Health/Watch" => method(TYPE_SERVER_STREAM, HEALTH_SERVICE, "Watch"),
        // grpc.reflection
        "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo" => {
            method(TYPE_BIDI_STREAM, REFLECTION_V1_SERVICE, "ServerReflectionInfo")
        }
        "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo" => {
            method(TYPE_BIDI_STREAM, REFLECTION_V1ALPHA_SERVICE, "ServerReflectionInfo")
        }
        _ => GrpcMethod::UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http_body_util::BodyExt as _;
    use tokio_stream::StreamExt as _;
    use tonic::{
        codegen::Bytes,
        transport::{Channel, Endpoint, Server, server::TcpIncoming},
    };
    use tonic_health::pb::{HealthCheckRequest, health_client::HealthClient};
    use ztreamer_chain::test_utils::mixed_records;
    use ztreamer_protocol::{
        EncodedRangeServer, proto, proto::compact_tx_streamer_client::CompactTxStreamerClient,
    };
    use ztreamer_service::test_utils::EphemeralService;

    use super::*;
    use crate::{
        metrics::GRPC_HANDLING_SECONDS_BUCKETS, metrics_endpoint::prometheus_builder,
        telemetry::GrpcSpan,
    };

    #[test]
    fn unknown_paths_collapse_to_single_bounded_label() {
        for path in [
            "/",
            "/evil.Service/RandomMethod-12345",
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/DoesNotExist",
            "/ztreamer.replicate.Replicator/Extra/Segment",
        ] {
            assert_eq!(classify_method(path), GrpcMethod::UNKNOWN, "{path}");
        }
        assert_eq!(
            classify_method("/ztreamer.recovery.Recovery/GetRecoveryTreeState"),
            GrpcMethod {
                grpc_type: TYPE_UNARY,
                grpc_service: RECOVERY_SERVICE,
                grpc_method: "GetRecoveryTreeState",
            }
        );
        assert_eq!(
            classify_method("/ztreamer.recovery.Recovery/GetRecoverySectionRoots"),
            GrpcMethod {
                grpc_type: TYPE_SERVER_STREAM,
                grpc_service: RECOVERY_SERVICE,
                grpc_method: "GetRecoverySectionRoots",
            }
        );
    }

    #[test]
    fn records_unary_encoded_range_errors_cancellation_and_prometheus_buckets() {
        let recorder = prometheus_builder().unwrap().build_recorder();
        let handle = recorder.handle();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                // Record an unrelated histogram to confirm only grpc_server_handling_seconds gets
                // explicit buckets and existing summaries stay untouched.
                metrics::histogram!("ztreamer.index.write.seconds", "stage" => "commit")
                    .record(0.012);

                let records = mixed_records(64);
                let ctx = EphemeralService::with_records(&records, None).await;
                let (health_reporter, health_service) = tonic_health::server::health_reporter();
                health_reporter.set_service_status("", tonic_health::ServingStatus::Serving).await;
                let incoming = TcpIncoming::bind(([127, 0, 0, 1], 0).into()).unwrap();
                let addr = incoming.local_addr().unwrap();
                tokio::spawn(
                    Server::builder()
                        .layer(GrpcSpan::layer())
                        .layer(GrpcMetricsLayer::new())
                        .add_service(health_service)
                        .add_service(EncodedRangeServer::new(ctx.service))
                        .serve_with_incoming(incoming),
                );

                let mut channel: Channel = Endpoint::from_shared(format!("http://{addr}"))
                    .unwrap()
                    .connect()
                    .await
                    .unwrap();
                let mut client = CompactTxStreamerClient::new(channel.clone());

                // 1. Unary OK
                client.get_lightd_info(proto::Empty {}).await.unwrap();

                // 2. Trailers-only errors in initial headers (NotFound + Unimplemented)
                let err = client
                    .get_tree_state(proto::BlockId { height: 0, hash: vec![0xaa; 32] })
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), Code::NotFound);
                let err = client.ping(proto::Duration::default()).await.unwrap_err();
                assert_eq!(err.code(), Code::Unimplemented);

                // 3. Pre-encoded GetBlockRange fast path (OK + mid-stream OutOfRange error)
                let range = proto::BlockRange {
                    start: Some(proto::BlockId { height: 0, hash: Vec::new() }),
                    end: Some(proto::BlockId { height: 63, hash: Vec::new() }),
                    pool_types: Vec::new(),
                };
                let mut stream = client.get_block_range(range).await.unwrap().into_inner();
                let mut count = 0usize;
                while let Some(block) = stream.next().await {
                    block.unwrap();
                    count += 1;
                }
                assert_eq!(count, 64);

                let past_tip = proto::BlockRange {
                    start: Some(proto::BlockId { height: 60, hash: Vec::new() }),
                    end: Some(proto::BlockId { height: 80, hash: Vec::new() }),
                    pool_types: Vec::new(),
                };
                let err = client.get_block_range(past_tip).await.unwrap_err();
                assert_eq!(err.code(), Code::OutOfRange);

                // 4. Client-streaming RPC (GetTaddressBalanceStream)
                let balance = client
                    .get_taddress_balance_stream(tokio_stream::empty::<proto::Address>())
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(balance.value_zat, 0);

                // 5. Unknown path collapses to "unknown" labels (bounded cardinality)
                std::future::poll_fn(|cx| channel.poll_ready(cx)).await.unwrap();
                let raw_req = Request::builder()
                    .method(http::Method::POST)
                    .uri("/attacker.Service/UniquePath98765")
                    .header(http::header::CONTENT_TYPE, "application/grpc")
                    .body(tonic::body::Body::empty())
                    .unwrap();
                let raw_resp = channel.call(raw_req).await.unwrap();
                assert_eq!(
                    raw_resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()),
                    Some("12")
                );
                let _ = raw_resp.into_body().collect().await.unwrap();

                // 6. Live HTTP/2 server-stream cancellation (Health/Watch stays open until client
                // drops it) -> records Canceled once and returns in_flight to 0.
                let mut health = HealthClient::new(channel);
                let mut watch = health
                    .watch(HealthCheckRequest { service: String::new() })
                    .await
                    .unwrap()
                    .into_inner();
                assert!(watch.message().await.unwrap().is_some());
                drop(watch);
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
        });

        let rendered = handle.render();
        // Exact go-grpc-prometheus counter names & labels
        assert!(
            rendered.contains(
                r#"grpc_server_started_total{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetLightdInfo"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetLightdInfo",grpc_code="OK"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetTreeState",grpc_code="NotFound"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="Ping",grpc_code="Unimplemented"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_started_total{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange"} 2"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange",grpc_code="OK"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange",grpc_code="OutOfRange"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="client_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetTaddressBalanceStream",grpc_code="OK"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_started_total{grpc_type="unknown",grpc_service="unknown",grpc_method="unknown"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="unknown",grpc_service="unknown",grpc_method="unknown",grpc_code="Unimplemented"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="server_stream",grpc_service="grpc.health.v1.Health",grpc_method="Watch",grpc_code="Canceled"} 1"#
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("UniquePath98765"), "unbounded path leaked:\n{rendered}");
        // Histogram buckets match go-grpc-prometheus defaults for grpc_server_handling_seconds only
        for bucket in GRPC_HANDLING_SECONDS_BUCKETS {
            let needle = format!(
                r#"grpc_server_handling_seconds_bucket{{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetLightdInfo",le="{bucket}"}}"#
            );
            assert!(rendered.contains(&needle), "missing bucket {bucket} in:\n{rendered}");
        }
        assert!(
            rendered.contains(
                r#"grpc_server_handling_seconds_count{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange"} 2"#
            ),
            "{rendered}"
        );
        // In-flight returns to 0 after completion and cancellation
        assert!(
            rendered.contains(
                r#"ztreamer_grpc_in_flight{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange"} 0"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"ztreamer_grpc_in_flight{grpc_type="server_stream",grpc_service="grpc.health.v1.Health",grpc_method="Watch"} 0"#
            ),
            "{rendered}"
        );
        // Existing histograms remain summaries (quantiles, no _bucket)
        assert!(
            rendered.contains(r#"ztreamer_index_write_seconds{stage="commit",quantile="0.5"}"#),
            "{rendered}"
        );
        assert!(!rendered.contains("ztreamer_index_write_seconds_bucket"), "{rendered}");
        // Privacy: no client IP address appears in /metrics output
        assert!(!rendered.contains("127.0.0.1"), "{rendered}");
    }

    #[tokio::test]
    async fn body_drop_without_trailers_records_canceled_once() {
        let recorder = prometheus_builder().unwrap().build_recorder();
        let handle = recorder.handle();

        // Directly test premature cancellation of a streaming body without HTTP/2 timing races.
        let body = http_body_util::Full::new(Bytes::from_static(b"chunk"));
        let metrics_body = metrics::with_local_recorder(&recorder, || MetricsBody {
            inner: body,
            state: BodyGuard {
                call: Some(GrpcCallGuard::start(classify_method(
                    "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange",
                ))),
                status: None,
                http_error: false,
            },
        });
        // Drop before reaching EOF or trailers -> must record Canceled once and in_flight = 0.
        metrics::with_local_recorder(&recorder, || {
            let _ = metrics_body.size_hint();
            drop(metrics_body);
        });

        let rendered = handle.render();
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange",grpc_code="Canceled"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"ztreamer_grpc_in_flight{grpc_type="server_stream",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetBlockRange"} 0"#
            ),
            "{rendered}"
        );
    }

    #[tokio::test]
    async fn trailers_only_initial_header_records_once_even_when_polled_to_eof() {
        let recorder = prometheus_builder().unwrap().build_recorder();
        let handle = recorder.handle();

        let mut response = Response::new(http_body_util::Empty::<Bytes>::new());
        response.headers_mut().insert("grpc-status", http::HeaderValue::from_static("5"));

        let wrapped = metrics::with_local_recorder(&recorder, || {
            let guard = GrpcCallGuard::start(classify_method(
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState",
            ));
            let header_status = grpc_status_from_headers(response.headers());
            let http_error = response.status() != StatusCode::OK;
            let mut opt_guard = Some(guard);
            if response.body().is_end_stream()
                && let Some(call) = opt_guard.take()
            {
                call.finish(header_status.unwrap_or(Code::Ok));
            }
            response.map(|inner| MetricsBody {
                inner,
                state: BodyGuard { call: opt_guard, status: header_status, http_error },
            })
        });
        let collected = wrapped.into_body().collect().await.unwrap();
        assert!(collected.to_bytes().is_empty());

        let rendered = handle.render();
        assert!(
            rendered.contains(
                r#"grpc_server_handled_total{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetTreeState",grpc_code="NotFound"} 1"#
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                r#"grpc_server_handling_seconds_count{grpc_type="unary",grpc_service="cash.z.wallet.sdk.rpc.CompactTxStreamer",grpc_method="GetTreeState"} 1"#
            ),
            "{rendered}"
        );
    }
}
