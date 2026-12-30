//! The metrics of the daemon: per-method gRPC counters, latency histogram, and in-flight gauge.
//!
//! The counter and histogram names, labels, and default buckets mirror `go-grpc-prometheus` v1.2.0
//! (as exposed by `lightwalletd` 0.7.0) so existing dashboards and alerts carry over directly.
//!
//! Each metric name and its help text is a constant in this file, and [`DESCRIBE`] gives the help
//! text to the recorder once. Other modules record only through the types of this file.

use std::{sync::LazyLock, time::Instant};

use metrics::{
    Gauge, Histogram, counter, describe_counter, describe_gauge, describe_histogram, gauge,
    histogram,
};
use tonic::Code;

/// Started gRPC requests, mirroring `go-grpc-prometheus`.
const GRPC_STARTED_TOTAL: &str = "grpc_server_started_total";
const GRPC_STARTED_TOTAL_HELP: &str = "Total number of RPCs started on the server.";

/// Completed gRPC requests by status code, mirroring `go-grpc-prometheus`.
const GRPC_HANDLED_TOTAL: &str = "grpc_server_handled_total";
const GRPC_HANDLED_TOTAL_HELP: &str =
    "Total number of RPCs completed on the server, regardless of success or failure.";

/// End-to-end gRPC response handling latency in seconds, mirroring `go-grpc-prometheus`.
pub(crate) const GRPC_HANDLING_SECONDS: &str = "grpc_server_handling_seconds";
const GRPC_HANDLING_SECONDS_HELP: &str = "Histogram of response latency (seconds) of gRPC that had been application-level handled by the server.";

/// In-flight gRPC requests currently executing on the server.
const GRPC_IN_FLIGHT: &str = "ztreamer.grpc.in_flight";
const GRPC_IN_FLIGHT_HELP: &str = "Number of gRPC requests currently in flight on the server.";

/// Default histogram buckets of `go-grpc-prometheus` v1.2.0 (`prometheus.DefBuckets`), in seconds.
pub(crate) const GRPC_HANDLING_SECONDS_BUCKETS: &[f64] =
    &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Gives the help text of each metric to the recorder once.
static DESCRIBE: LazyLock<()> = LazyLock::new(|| {
    describe_counter!(GRPC_STARTED_TOTAL, GRPC_STARTED_TOTAL_HELP);
    describe_counter!(GRPC_HANDLED_TOTAL, GRPC_HANDLED_TOTAL_HELP);
    describe_histogram!(GRPC_HANDLING_SECONDS, GRPC_HANDLING_SECONDS_HELP);
    describe_gauge!(GRPC_IN_FLIGHT, GRPC_IN_FLIGHT_HELP);
});

/// Static bounded label tuple for one gRPC method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GrpcMethod {
    /// `unary`, `client_stream`, `server_stream`, `bidi_stream`, or `unknown`.
    pub(crate) grpc_type: &'static str,
    /// Fully qualified protobuf service name, or `unknown`.
    pub(crate) grpc_service: &'static str,
    /// RPC method name, or `unknown`.
    pub(crate) grpc_method: &'static str,
}

impl GrpcMethod {
    /// Fallback label tuple for any unrecognized path, bounding label cardinality.
    pub(crate) const UNKNOWN: Self =
        Self { grpc_type: "unknown", grpc_service: "unknown", grpc_method: "unknown" };
}

/// Active call guard that records start on creation and completion exactly once on [`Self::finish`]
/// or [`Drop`] (as `Canceled`).
#[derive(Debug)]
pub(crate) struct GrpcCallGuard {
    active: Option<ActiveCall>,
}

#[derive(Debug)]
struct ActiveCall {
    method: GrpcMethod,
    in_flight: Gauge,
    handling_seconds: Histogram,
    started_at: Instant,
}

impl GrpcCallGuard {
    /// Increments `grpc_server_started_total` and `ztreamer.grpc.in_flight`, and starts the
    /// handling timer for `method`.
    pub(crate) fn start(method: GrpcMethod) -> Self {
        LazyLock::force(&DESCRIBE);
        counter!(
            GRPC_STARTED_TOTAL,
            "grpc_type" => method.grpc_type,
            "grpc_service" => method.grpc_service,
            "grpc_method" => method.grpc_method,
        )
        .increment(1);
        let in_flight = gauge!(
            GRPC_IN_FLIGHT,
            "grpc_type" => method.grpc_type,
            "grpc_service" => method.grpc_service,
            "grpc_method" => method.grpc_method,
        );
        in_flight.increment(1.0);
        let handling_seconds = histogram!(
            GRPC_HANDLING_SECONDS,
            "grpc_type" => method.grpc_type,
            "grpc_service" => method.grpc_service,
            "grpc_method" => method.grpc_method,
        );
        Self {
            active: Some(ActiveCall {
                method,
                in_flight,
                handling_seconds,
                started_at: Instant::now(),
            }),
        }
    }

    /// Records completion with `code`, decrements in-flight, and observes elapsed seconds.
    pub(crate) fn finish(mut self, code: Code) {
        self.record(code);
    }

    fn record(&mut self, code: Code) {
        let Some(active) = self.active.take() else {
            return;
        };
        active.in_flight.decrement(1.0);
        active.handling_seconds.record(active.started_at.elapsed().as_secs_f64());
        counter!(
            GRPC_HANDLED_TOTAL,
            "grpc_type" => active.method.grpc_type,
            "grpc_service" => active.method.grpc_service,
            "grpc_method" => active.method.grpc_method,
            "grpc_code" => grpc_code_label(code),
        )
        .increment(1);
    }
}

impl Drop for GrpcCallGuard {
    fn drop(&mut self) {
        self.record(Code::Cancelled);
    }
}

/// Maps a gRPC status code to its `google.golang.org/grpc/codes` `Code.String()` label value,
/// matching `go-grpc-prometheus` v1.2.0.
pub(crate) const fn grpc_code_label(code: Code) -> &'static str {
    match code {
        Code::Ok => "OK",
        Code::Cancelled => "Canceled",
        Code::Unknown => "Unknown",
        Code::InvalidArgument => "InvalidArgument",
        Code::DeadlineExceeded => "DeadlineExceeded",
        Code::NotFound => "NotFound",
        Code::AlreadyExists => "AlreadyExists",
        Code::PermissionDenied => "PermissionDenied",
        Code::ResourceExhausted => "ResourceExhausted",
        Code::FailedPrecondition => "FailedPrecondition",
        Code::Aborted => "Aborted",
        Code::OutOfRange => "OutOfRange",
        Code::Unimplemented => "Unimplemented",
        Code::Internal => "Internal",
        Code::Unavailable => "Unavailable",
        Code::DataLoss => "DataLoss",
        Code::Unauthenticated => "Unauthenticated",
    }
}
