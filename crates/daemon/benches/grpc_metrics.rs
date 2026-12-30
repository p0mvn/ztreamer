//! Overhead microbenchmark for [`GrpcMetricsLayer`] over an in-process Tower service with a
//! live Prometheus recorder installed.

#![allow(missing_docs)]

use std::{
    convert::Infallible,
    future::{Ready, ready},
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};

use criterion::{Criterion, criterion_group, criterion_main};
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body::{Body, Frame};
use http_body_util::BodyExt as _;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use tonic::codegen::Bytes;
use tower_layer::Layer as _;
use tower_service::Service;
use ztreamer_daemon::GrpcMetricsLayer;

const BUCKETS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Clone, Copy)]
struct DummyGrpcService;

struct DummyBody {
    stage: u8,
}

impl Body for DummyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stage {
            0 => {
                self.stage = 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"\x00\x00\x00\x00\x00")))))
            }
            1 => {
                self.stage = 2;
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            _ => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.stage >= 2
    }
}

impl Service<Request<()>> for DummyGrpcService {
    type Response = Response<DummyBody>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<()>) -> Self::Future {
        ready(Ok(Response::new(DummyBody { stage: 0 })))
    }
}

fn grpc_metrics_overhead(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let recorder = PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Full("grpc_server_handling_seconds".to_owned()), BUCKETS)
        .unwrap()
        .build_recorder();
    let _handle = recorder.handle();
    let _ = metrics::set_global_recorder(recorder);

    let mut group = c.benchmark_group("grpc_metrics_layer");
    group.bench_function("baseline_unwrapped", |b| {
        b.to_async(&runtime).iter(|| async {
            let mut svc = DummyGrpcService;
            let req = Request::builder()
                .uri("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo")
                .body(())
                .unwrap();
            let resp = svc.call(req).await.unwrap();
            black_box(resp.into_body().collect().await.unwrap());
        });
    });
    group.bench_function("with_grpc_metrics_layer", |b| {
        let base = GrpcMetricsLayer::new().layer(DummyGrpcService);
        b.to_async(&runtime).iter(|| {
            let mut svc = base.clone();
            async move {
                let req = Request::builder()
                    .uri("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo")
                    .body(())
                    .unwrap();
                let resp = svc.call(req).await.unwrap();
                black_box(resp.into_body().collect().await.unwrap());
            }
        });
    });
    group.finish();
}

criterion_group!(benches, grpc_metrics_overhead);
criterion_main!(benches);
