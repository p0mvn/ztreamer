//! The Prometheus endpoint of `ztreamerd`. It serves the metrics of ztreamer in both modes, and
//! the metrics of the Zakura node in the embedded mode: both record to the one global recorder.

use std::net::SocketAddr;

use eyre::{Result, WrapErr};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use tracing::info;

use crate::metrics::{GRPC_HANDLING_SECONDS, GRPC_HANDLING_SECONDS_BUCKETS};

/// The Prometheus endpoint at one address.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MetricsEndpoint(SocketAddr);

impl MetricsEndpoint {
    pub(crate) const fn new(address: SocketAddr) -> Self {
        Self(address)
    }

    /// Installs the global recorder and starts the HTTP listener on the Tokio runtime of the
    /// caller. It fails when the address is in use, or when the process has a recorder.
    pub(crate) fn start(self) -> Result<()> {
        let Self(address) = self;
        prometheus_builder()?
            .with_http_listener(address)
            .install()
            .wrap_err_with(|| format!("open the metrics endpoint at {address}"))?;
        info!(%address, "opened the metrics endpoint");
        Ok(())
    }
}

/// Configures Prometheus buckets exclusively for `grpc_server_handling_seconds`, leaving all
/// existing summary metrics untouched.
pub(crate) fn prometheus_builder() -> Result<PrometheusBuilder> {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full(GRPC_HANDLING_SECONDS.to_owned()),
            GRPC_HANDLING_SECONDS_BUCKETS,
        )
        .wrap_err("configure Prometheus buckets for grpc_server_handling_seconds")
}
