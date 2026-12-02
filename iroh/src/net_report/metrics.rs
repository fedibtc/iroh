use iroh_metrics::{Counter, MetricsGroup};
use serde::{Deserialize, Serialize};

/// Enum of metrics for the module
#[derive(Debug, Default, MetricsGroup, Serialize, Deserialize)]
#[metrics(name = "net_report")]
#[non_exhaustive]
pub struct Metrics {
    /// Number of reports executed by net_report, including full reports.
    pub reports: Counter,
    /// Number of full reports executed by net_report
    pub reports_full: Counter,
    /// Number of port mapping attempts.
    pub portmap_attempts: Counter,
    /// Number of times an external address was obtained via port mapping.
    pub portmap_external_address_updated: Counter,

    /// UDP payload bytes sent on QUIC address discovery connections to relays.
    ///
    /// These connections share the endpoint's socket, so these bytes are also
    /// in the socket's direct-path counters.
    pub qad_send_bytes: Counter,
    /// UDP payload bytes received on QUIC address discovery connections.
    pub qad_recv_bytes: Counter,
    /// UDP datagrams sent on QUIC address discovery connections.
    pub qad_send_datagrams: Counter,
    /// UDP datagrams received on QUIC address discovery connections.
    pub qad_recv_datagrams: Counter,
}
