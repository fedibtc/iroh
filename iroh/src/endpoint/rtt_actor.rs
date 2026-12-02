//! Actor which coordinates the congestion controller for the magic socket

use std::{pin::Pin, sync::Arc, task::Poll};

use iroh_base::NodeId;
use n0_future::{
    task::{self, AbortOnDropHandle},
    MergeUnbounded, Stream, StreamExt,
};
use tokio::sync::mpsc;
use tracing::{debug, info_span, Instrument};

use n0_future::time::{self, Duration, Interval, MissedTickBehavior};

use crate::{magicsock::ConnectionType, metrics::MagicsockMetrics, watchable::WatcherStream};

/// How often the actor checks whether a connection it watches is gone.
///
/// Nothing else wakes the actor for a connection whose path stopped changing, and its
/// weak handle keeps the connection's allocation until the actor drops it.
const LIVENESS_CHECK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(super) struct RttHandle {
    // We should and some point use this to propagate panics and errors.
    pub(super) _handle: AbortOnDropHandle<()>,
    pub(super) msg_tx: mpsc::Sender<RttMessage>,
}

impl RttHandle {
    pub(super) fn new(metrics: Arc<MagicsockMetrics>) -> Self {
        let mut actor = RttActor {
            connection_events: Default::default(),
            metrics,
            liveness_check_interval: LIVENESS_CHECK_INTERVAL,
        };
        let (msg_tx, msg_rx) = mpsc::channel(16);
        let handle = task::spawn(
            async move {
                actor.run(msg_rx).await;
            }
            .instrument(info_span!("rtt-actor")),
        );
        Self {
            _handle: AbortOnDropHandle::new(handle),
            msg_tx,
        }
    }
}

/// Messages to send to the [`RttActor`].
#[derive(Debug)]
pub(super) enum RttMessage {
    /// Informs the [`RttActor`] of a new connection is should monitor.
    NewConnection {
        /// The connection.
        connection: quinn::WeakConnectionHandle,
        /// Path changes for this connection from the magic socket.
        conn_type_changes: WatcherStream<ConnectionType>,
        /// For reporting-only, the Node ID of this connection.
        node_id: NodeId,
    },
}

/// Actor to coordinate congestion controller state with magic socket state.
///
/// The magic socket can change the underlying network path, between two nodes.  If we can
/// inform the QUIC congestion controller of this event it will work much more efficiently.
#[derive(derive_more::Debug)]
struct RttActor {
    /// Stream of connection type changes.
    #[debug("MergeUnbounded<WatcherStream<ConnectionType>>")]
    connection_events: MergeUnbounded<MappedStream>,
    metrics: Arc<MagicsockMetrics>,
    /// [`LIVENESS_CHECK_INTERVAL`], shorter in tests.
    liveness_check_interval: Duration,
}

#[derive(Debug)]
struct MappedStream {
    stream: WatcherStream<ConnectionType>,
    node_id: NodeId,
    /// Reference to the connection.
    connection: quinn::WeakConnectionHandle,
    /// This an indiciator of whether this connection was direct before.
    /// This helps establish metrics on number of connections that became direct.
    was_direct_before: bool,
    /// Wakes the stream to end it once the connection is gone, which drops the weak
    /// handle and with it the connection's allocation.
    liveness_check: Interval,
}

struct ConnectionEvent {
    became_direct: bool,
}

impl Stream for MappedStream {
    type Item = ConnectionEvent;

    /// Performs the congestion controller reset for a magic socket path change.
    ///
    /// Regardless of which kind of path we are changed to, the congestion controller needs
    /// resetting.  Even when switching to mixed we should reset the state as e.g. switching
    /// from direct to mixed back to direct should be a rare exception and is a bug if this
    /// happens commonly.
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        while self.liveness_check.poll_tick(cx).is_ready() {
            if !self.connection.is_alive() {
                return Poll::Ready(None);
            }
        }
        match Pin::new(&mut self.stream).poll_next(cx) {
            Poll::Ready(Some(new_conn_type)) => {
                let mut became_direct = false;
                if self.connection.network_path_changed() {
                    debug!(
                        node_id = %self.node_id.fmt_short(),
                        new_type = ?new_conn_type,
                        "Congestion controller state reset",
                    );
                    if !self.was_direct_before && matches!(new_conn_type, ConnectionType::Direct(_))
                    {
                        self.was_direct_before = true;
                        became_direct = true
                    }
                };
                Poll::Ready(Some(ConnectionEvent { became_direct }))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl RttActor {
    /// Runs the actor main loop.
    ///
    /// The main loop will finish when the sender is dropped.
    async fn run(&mut self, mut msg_rx: mpsc::Receiver<RttMessage>) {
        loop {
            tokio::select! {
                biased;
                msg = msg_rx.recv() => {
                    match msg {
                        Some(msg) => self.handle_msg(msg),
                        None => break,
                    }
                }
                event = self.connection_events.next(), if !self.connection_events.is_empty() => {
                    if event.map(|e| e.became_direct).unwrap_or(false) {
                        self.metrics.connection_became_direct.inc();
                    }
                }
            }
        }
        debug!("rtt-actor finished");
    }

    /// Handle actor messages.
    fn handle_msg(&mut self, msg: RttMessage) {
        match msg {
            RttMessage::NewConnection {
                connection,
                conn_type_changes,
                node_id,
            } => {
                self.handle_new_connection(connection, conn_type_changes, node_id);
            }
        }
    }

    /// Handles the new connection message.
    fn handle_new_connection(
        &mut self,
        connection: quinn::WeakConnectionHandle,
        conn_type_changes: WatcherStream<ConnectionType>,
        node_id: NodeId,
    ) {
        let mut liveness_check = time::interval(self.liveness_check_interval);
        liveness_check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        self.connection_events.push(MappedStream {
            stream: conn_type_changes,
            connection,
            node_id,
            was_direct_before: false,
            liveness_check,
        });
        self.metrics.connection_handshake_success.inc();
    }
}

#[cfg(test)]
mod tests {
    use testresult::TestResult;

    use super::*;
    use crate::{endpoint::Endpoint, RelayMode};

    const TEST_ALPN: &[u8] = b"n0/iroh/test/rtt-actor";

    /// Regression test: the actor must forget a connection once it is gone.
    ///
    /// The actor keeps a weak handle to every connection it is told about, until the
    /// remote's connection type watcher ends. That watcher lives as long as the remote is
    /// known to the endpoint, so for a remote that is dialed again and again the handles
    /// accumulated, and each weak handle kept the allocation of its closed connection:
    /// memory grew with every handshake.
    #[tokio::test]
    async fn test_actor_forgets_closed_connections() -> TestResult {
        let server = Endpoint::builder()
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;
        let client = Endpoint::builder()
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        let accept = task::spawn({
            let server = server.clone();
            async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(connecting) = incoming.accept() {
                        if let Ok(conn) = connecting.await {
                            task::spawn(async move { conn.closed().await });
                        }
                    }
                }
            }
        });
        let mut actor = test_actor();
        let addr = server.node_addr().await?;
        for _ in 0..4 {
            let conn = client.connect(addr.clone(), TEST_ALPN).await?;
            actor.handle_new_connection(
                conn.inner.weak_handle(),
                client.conn_type(addr.node_id)?.stream(),
                addr.node_id,
            );
            conn.close(0u32.into(), b"done");
        }

        // The remote stays known, so only a closed connection can end its stream.
        time::timeout(Duration::from_secs(10), async {
            while !actor.connection_events.is_empty() {
                let _ =
                    time::timeout(Duration::from_millis(100), actor.connection_events.next()).await;
            }
        })
        .await
        .map_err(|_| "the actor kept closed connections")?;

        accept.abort();
        client.close().await;
        server.close().await;
        Ok(())
    }

    fn test_actor() -> RttActor {
        RttActor {
            connection_events: Default::default(),
            metrics: Default::default(),
            liveness_check_interval: Duration::from_millis(50),
        }
    }
}
