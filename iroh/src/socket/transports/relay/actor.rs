//! The relay actor.
//!
//! The [`RelayActor`] handles all the relay connections.  It is helped by the
//! [`ActiveRelayActor`] which handles a single relay connection.
//!
//! - The [`RelayActor`] manages all connections to relay servers.
//!   - It starts a new [`ActiveRelayActor`] for each relay server needed.
//!   - The [`ActiveRelayActor`] will exit when unused.
//!     - Unless it is for the home relay, this one never exits.
//!   - Each [`ActiveRelayActor`] uses a relay [`Client`].
//!     - The relay [`Client`] is a `Stream` and `Sink` directly connected to the
//!       `TcpStream` connected to the relay server.
//!   - Each [`ActiveRelayActor`] will try and maintain a connection with the relay server.
//!     - If connections fail, exponential backoff is used for reconnections.
//! - When `AsyncUdpSocket` needs to send datagrams:
//!   - It puts them on a queue to the [`RelayActor`].
//!   - The [`RelayActor`] ensures the correct [`ActiveRelayActor`] is running and
//!     forwards datagrams to it.
//!   - The ActiveRelayActor sends datagrams directly to the relay server.
//! - The relay receive path is:
//!   - Whenever [`ActiveRelayActor`] is connected it reads from the underlying `TcpStream`.
//!   - Received datagrams are placed on an mpsc channel that now bypasses the
//!     [`RelayActor`] and goes straight to the `AsyncUpdSocket` interface.
//!
//! [`Client`]: iroh_relay::client::Client

#[cfg(test)]
use std::net::SocketAddr;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::IpAddr,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use backon::{Backoff, BackoffBuilder, ExponentialBuilder};
use iroh_base::{EndpointId, RelayUrl, SecretKey};
use iroh_relay::{
    self as relay, PingTracker, RelayMap,
    client::{Client, ConnectError, RecvError, SendError},
    protos::{
        handshake,
        relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg, Status},
    },
};
use n0_error::{AnyError, e, stack_error};
use n0_future::{
    SinkExt, StreamExt,
    task::{AbortHandle, JoinError, JoinSet},
    time::{self, Duration, Instant, MissedTickBehavior},
};
use n0_watcher::Watchable;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Level, debug, error, event, info, info_span, instrument, trace, warn};
use url::Url;

use super::RelaySendReceiver;
#[cfg(not(wasm_browser))]
use crate::dns::DnsResolver;
use crate::{endpoint::RelayStatus, net_report::Report, socket::Metrics as SocketMetrics};

/// How long a non-home relay connection needs to be idle (last written to) before we close it.
const RELAY_INACTIVE_CLEANUP_TIME: Duration = Duration::from_secs(60);

/// Interval in which we ping the relay server to ensure the connection is alive.
///
/// The default QUIC max_idle_timeout is 30s, so setting that to half this time gives some
/// chance of recovering.
const PING_INTERVAL: Duration = Duration::from_secs(15);

/// Number of datagrams which can be sent to the relay server in one batch.
///
/// This means while this batch is sending to the server no other relay protocol frames can
/// be sent to the server, e.g. no Ping frames or so.  While the maximum packet size is
/// rather large, each item can typically be expected to up to 1500 or the max GSO size.
const SEND_DATAGRAM_BATCH_SIZE: usize = 20;

/// Timeout for establishing the relay connection.
///
/// This includes DNS, dialing the server, upgrading the connection, and completing the
/// handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time after which the [`ActiveRelayActor`] will drop undeliverable datagrams.
///
/// When the [`ActiveRelayActor`] is not connected it can not deliver datagrams.  However it
/// will still receive datagrams to send from the [`RelayActor`].  If connecting takes
/// longer than this timeout datagrams will be dropped.
///
/// This value is set to 3 times the QUIC initial Probe Timeout (PTO).
const UNDELIVERABLE_DATAGRAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Timeout for closing the relay connection gracefully.
///
/// Must stay below the time the [`RelayActor`] waits for its [`ActiveRelayActor`]s to shut down.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// How long an [`ActiveRelayActor`] has to answer a check before it is replaced.
const ACTOR_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Interval in which the [`RelayActor`] checks that every [`ActiveRelayActor`] still answers.
///
/// Nothing else finds a hung actor: datagrams and messages for it are dropped once its queues
/// are full.
const ACTOR_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// An actor which handles the connection to a single relay server.
///
/// It is responsible for maintaining the connection to the relay server and handling all
/// communication with it.
///
/// The actor shuts down itself on inactivity: inactivity is determined when no more
/// datagrams are being queued to send.
///
/// This actor has 3 main states it can be in, each has it's dedicated run loop:
///
/// - Dialing the relay server.
///
///   This will continuously dial the server until connected, using exponential backoff if
///   it can not connect.  See [`ActiveRelayActor::run_dialing`].
///
/// - Connected to the relay server.
///
///   This state allows receiving from the relay server, though sending is idle in this
///   state.  See [`ActiveRelayActor::run_connected`].
///
/// - Sending to the relay server.
///
///   This is a sub-state of `connected` so the actor can still be receiving from the relay
///   server at this time.  However it is actively sending data to the server so can not
///   consume any further items from inboxes which will result in sending more data to the
///   server until the actor goes back to the `connected` state.
///
/// All these are driven from the top-level [`ActiveRelayActor::run`] loop.
#[derive(Debug)]
struct ActiveRelayActor {
    // The inboxes and channels this actor communicates over.
    /// Inbox for messages which should be handled without any blocking.
    prio_inbox: mpsc::Receiver<ActiveRelayPrioMessage>,
    /// Inbox for messages which involve sending to the relay server.
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    /// Queue for received relay datagrams.
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    /// Channel on which we queue packets to send to the relay.
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,

    // Other actor state.
    /// The relay server for this actor.
    url: RelayUrl,
    /// Builder which can repeatedly build a relay client.
    relay_client_builder: relay::client::ClientBuilder,
    /// Whether or not this is the home relay server.
    ///
    /// The home relay server needs to maintain it's connection to the relay server, even if
    /// the relay actor is otherwise idle.
    is_home_relay: bool,
    /// When this expires the actor has been idle and should shut down.
    ///
    /// Unless it is managing the home relay connection.  Inactivity is only tracked on the
    /// last datagram sent to the relay, received datagrams will trigger QUIC ACKs which is
    /// sufficient to keep active connections open.
    inactive_timeout: Pin<Box<time::Sleep>>,
    /// Token indicating the [`ActiveRelayActor`] should stop.
    stop_token: CancellationToken,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
    /// Endpoints which are reachable via this relay server, empty while not connected.
    ///
    /// Shared with the [`RelayActor`], which looks up routes here instead of asking: it must
    /// not wait for one relay while it sends to the others.
    endpoints_present: EndpointsPresent,
}

/// See [`ActiveRelayActor::endpoints_present`]. Only locked for single operations on the set.
type EndpointsPresent = Arc<Mutex<BTreeSet<EndpointId>>>;

#[derive(Debug, strum::IntoStaticStr)]
enum ActiveRelayMessage {
    /// Triggers a connection check to the relay server.
    ///
    /// Sometimes it is known the local network interfaces have changed in which case it
    /// might be prudent to check if the relay connection is still working.  `Vec<IpAddr>`
    /// should contain the current local IP addresses.  If the connection uses a local
    /// socket with an IP address in this list the relay server will be pinged.  If the
    /// connection uses a local socket with an IP address not in this list the server will
    /// always re-connect.
    CheckConnection { local_ips: Vec<IpAddr> },
    /// Sets this relay as the home relay, or not.
    SetHomeRelay(bool),
    #[cfg(test)]
    GetLocalAddr(oneshot::Sender<Option<SocketAddr>>),
    #[cfg(test)]
    PingServer(oneshot::Sender<()>),
    /// Makes a connected actor stop doing anything, without ending its task.
    #[cfg(test)]
    Hang,
    /// Makes a connected actor block its thread until the sender is dropped, then lose its
    /// connection.
    #[cfg(test)]
    BlockThread(Mutex<std::sync::mpsc::Receiver<()>>),
}

/// Messages for the [`ActiveRelayActor`] which should never block.
///
/// Most messages in the [`ActiveRelayMessage`] enum trigger sending to the relay server,
/// which can be blocking.  So the actor may not always be processing that inbox.  Messages
/// here are processed immediately.
#[derive(Debug)]
enum ActiveRelayPrioMessage {
    /// Returns whether or not this relay can reach the EndpointId.
    HasEndpointRoute(EndpointId, oneshot::Sender<bool>),
}

/// Configuration needed to start an [`ActiveRelayActor`].
#[derive(Debug)]
struct ActiveRelayActorOptions {
    url: RelayUrl,
    prio_inbox_: mpsc::Receiver<ActiveRelayPrioMessage>,
    inbox: mpsc::Receiver<ActiveRelayMessage>,
    relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
    relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
    connection_opts: RelayConnectionOptions,
    stop_token: CancellationToken,
    metrics: Arc<SocketMetrics>,
    my_relay: HomeRelayWatch,
}

/// Configuration needed to create a connection to a relay server.
#[derive(Debug, Clone)]
struct RelayConnectionOptions {
    secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    dns_resolver: DnsResolver,
    proxy_url: Option<Url>,
    min_protocol_version: crate::RelayProtocolVersion,
    prefer_ipv6: Arc<AtomicBool>,
    tls_config: rustls::ClientConfig,
    auth_token: Option<String>,
}

/// Possible reasons for a failed relay connection.
#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RelayConnectionError {
    #[error("Failed to connect to relay server")]
    Dial { source: DialError },
    #[error("Failed to handshake with relay server")]
    Handshake { source: RunError },
    #[error("Lost connection to relay server")]
    Established { source: RunError },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum RunError {
    #[error("Send timeout")]
    SendTimeout,
    #[error("Ping timeout")]
    PingTimeout,
    #[error("Local IP no longer valid")]
    LocalIpInvalid,
    #[error("No local address")]
    LocalAddrMissing,
    #[error("Stream closed by server.")]
    StreamClosedServer,
    #[error("Client stream read failed")]
    ClientStreamRead {
        #[error(std_err)]
        source: RecvError,
    },
    #[error("Client stream write failed")]
    ClientStreamWrite {
        #[error(std_err)]
        source: SendError,
    },
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
enum DialError {
    #[error("timeout (>{timeout:?}) trying to establish a connection")]
    Timeout { timeout: Duration },
    #[error("unable to connect")]
    Connect { source: ConnectError },
}

impl ActiveRelayActor {
    fn new(opts: ActiveRelayActorOptions) -> Self {
        let ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox,
            inbox,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts,
            stop_token,
            metrics,
            my_relay,
        } = opts;
        let relay_client_builder = Self::create_relay_builder(url.clone(), connection_opts);
        ActiveRelayActor {
            prio_inbox,
            inbox,
            relay_datagrams_recv,
            relay_datagrams_send,
            url,
            relay_client_builder,
            is_home_relay: false,
            inactive_timeout: Box::pin(time::sleep(RELAY_INACTIVE_CLEANUP_TIME)),
            my_relay: my_relay.for_actor(stop_token.clone()),
            stop_token,
            metrics,
            endpoints_present: Default::default(),
        }
    }

    fn create_relay_builder(
        url: RelayUrl,
        opts: RelayConnectionOptions,
    ) -> relay::client::ClientBuilder {
        let RelayConnectionOptions {
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
            proxy_url,
            min_protocol_version,
            prefer_ipv6,
            tls_config,
            auth_token,
        } = opts;

        let mut builder = relay::client::ClientBuilder::new(
            url,
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
        )
        .tls_client_config(tls_config)
        .min_protocol_version(min_protocol_version)
        .address_family_selector(move || prefer_ipv6.load(Ordering::Relaxed));
        if let Some(proxy_url) = proxy_url {
            builder = builder.proxy_url(proxy_url);
        }

        if let Some(token) = auth_token {
            builder = builder.auth_token(token);
        }
        builder
    }

    /// The main actor run loop.
    ///
    /// Primarily switches between the dialing and connected states.
    async fn run(mut self) {
        let mut backoff = Self::build_backoff();

        while let Err(err) = self.run_once().await {
            debug!("{err:#}");
            let was_established = matches!(err, RelayConnectionError::Established { .. });
            let last_failure = Some(Arc::new(RelayConnectionFailure::new(err)));
            self.my_relay.set_status(
                &self.url,
                RelayConnectionState::Disconnected { last_failure },
            );
            if !was_established {
                // If dialing failed, or if the relay connection failed before we received a pong,
                // we wait an exponentially increasing time until we attempt to reconnect again.
                let Some(delay) = backoff.next() else {
                    debug!("retries exceeded");
                    break;
                };
                debug!("retry in {delay:?}");
                if !self.sleep_backoff(delay).await {
                    break;
                }
            } else {
                // If the relay connection remained established long enough so that we received a pong
                // from the relay server, we reset the backoff and attempt to reconnect immediately.
                backoff = Self::build_backoff();
            }
        }
        debug!("exiting");
    }

    /// Waits out a reconnect backoff delay while still answering priority messages.
    ///
    /// Other active relays may query [`ActiveRelayPrioMessage::HasEndpointRoute`] on this
    /// relay while it is backing off, e.g. when [`RelayActor`] is looking for an existing
    /// relay connection to an endpoint. Answering immediately (with `false`, since a
    /// disconnected relay cannot have an endpoint route) keeps that lookup from stalling
    /// for however long is left of this relay's own unrelated backoff.
    ///
    /// The inbox and the inactivity timeout are served as in [`Self::run_dialing`], whose
    /// dial can fail before it gets to them.
    ///
    /// Returns `false` if the actor should shut down instead of retrying.
    async fn sleep_backoff(&mut self, delay: Duration) -> bool {
        let sleep = time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    return false;
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        return false;
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        return false;
                    };
                    self.handle_msg_while_disconnected(msg);
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive, exiting.");
                    return false;
                }
                _ = &mut sleep => return true,
            }
        }
    }

    /// Handles an inbox message while not connected to the relay server.
    fn handle_msg_while_disconnected(&mut self, msg: ActiveRelayMessage) {
        match msg {
            ActiveRelayMessage::SetHomeRelay(is_home) => {
                self.set_home_relay(is_home);
            }
            ActiveRelayMessage::CheckConnection { .. } => {}
            #[cfg(test)]
            ActiveRelayMessage::GetLocalAddr(sender) => {
                sender.send(None).ok();
            }
            #[cfg(test)]
            ActiveRelayMessage::PingServer(sender) => {
                drop(sender);
            }
            #[cfg(test)]
            ActiveRelayMessage::Hang | ActiveRelayMessage::BlockThread(_) => {}
        }
    }

    fn build_backoff() -> impl Backoff {
        ExponentialBuilder::new()
            .with_min_delay(Duration::from_millis(10))
            .with_max_delay(Duration::from_secs(16))
            .with_jitter()
            .without_max_times()
            .build()
    }

    /// Attempt to connect to the relay, and run the connected actor loop.
    ///
    /// Returns `Ok(())` if the actor loop should shut down. Returns an error if dialing failed,
    /// or if the relay connection failed while connected. In both cases, the connection should
    /// be retried with a backoff.
    #[allow(clippy::result_large_err)]
    async fn run_once(&mut self) -> Result<(), RelayConnectionError> {
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connecting);
        let client = match self.run_dialing().instrument(info_span!("dialing")).await {
            Some(Ok(client)) => client,
            Some(Err(err)) => {
                self.metrics.relay_conns_failed.inc();
                return Err(e!(RelayConnectionError::Dial, err));
            }
            None => return Ok(()),
        };
        self.my_relay
            .set_status(&self.url, RelayConnectionState::Connected);
        self.metrics.relay_conns_success.inc();
        let res = self
            .run_connected(client)
            .instrument(info_span!("connected"))
            .await;
        self.clear_endpoints_present();
        self.metrics.relay_conns_closed.inc();
        res
    }

    fn clear_endpoints_present(&self) {
        self.endpoints_present.lock().expect("poisoned").clear();
    }

    fn is_endpoint_present(&self, endpoint: &EndpointId) -> bool {
        self.endpoints_present
            .lock()
            .expect("poisoned")
            .contains(endpoint)
    }

    fn reset_inactive_timeout(&mut self) {
        self.inactive_timeout
            .as_mut()
            .reset(Instant::now() + RELAY_INACTIVE_CLEANUP_TIME);
    }

    fn set_home_relay(&mut self, is_home: bool) {
        let prev = std::mem::replace(&mut self.is_home_relay, is_home);
        if self.is_home_relay != prev {
            event!(
                target: "iroh::_events::relay::home_changed",
                Level::DEBUG,
                url = %self.url,
                home_relay = self.is_home_relay,
            );
        }
    }

    /// Actor loop when connecting to the relay server.
    ///
    /// Returns `None` if the actor needs to shut down.  Returns `Some(Ok(client))` when the
    /// connection is established, and `Some(Err(err))` if dialing the relay failed.
    async fn run_dialing(&mut self) -> Option<Result<iroh_relay::client::Client, DialError>> {
        trace!("Actor loop: connecting to relay.");

        // We regularly flush the relay_datagrams_send queue so it is not full of stale
        // packets while reconnecting.  Those datagrams are dropped and the QUIC congestion
        // controller will have to handle this (DISCO packets do not yet have retry).  This
        // is not an ideal mechanism, an alternative approach would be to use
        // e.g. ConcurrentQueue with force_push, though now you might still send very stale
        // packets when eventually connected.  So perhaps this is a reasonable compromise.
        let mut send_datagram_flush = time::interval(UNDELIVERABLE_DATAGRAM_TIMEOUT);
        send_datagram_flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        send_datagram_flush.reset(); // Skip the immediate interval

        let dialing_fut = self.dial_relay();
        tokio::pin!(dialing_fut);
        loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break None;
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break None;
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
                res = &mut dialing_fut => {
                    match res {
                        Ok(client) => {
                            break Some(Ok(client));
                        }
                        Err(err) => {
                            break Some(Err(err));
                        }
                    }
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox closed, shutdown.");
                        break None;
                    };
                    self.handle_msg_while_disconnected(msg);
                }
                _ = send_datagram_flush.tick() => {
                    self.reset_inactive_timeout();
                    let mut logged = false;
                    while self.relay_datagrams_send.try_recv().is_ok() {
                        if !logged {
                            debug!(?UNDELIVERABLE_DATAGRAM_TIMEOUT, "Dropping datagrams to send.");
                            logged = true;
                        }
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!(?RELAY_INACTIVE_CLEANUP_TIME, "Inactive, exiting.");
                    break None;
                }
            }
        }
    }

    /// Returns a future which will complete once connected to the relay server.
    ///
    /// The future only completes once the connection is established and retries
    /// connections.  It currently does not ever return `Err` as the retries continue
    /// forever.
    // This is using `impl Future` to return a future without a reference to self.
    fn dial_relay(&self) -> impl Future<Output = Result<Client, DialError>> + use<> {
        let client_builder = self.relay_client_builder.clone();
        async move {
            match time::timeout(CONNECT_TIMEOUT, client_builder.connect()).await {
                Ok(Ok(client)) => Ok(client),
                Ok(Err(err)) => Err(e!(DialError::Connect, err)),
                Err(_) => Err(e!(DialError::Timeout {
                    timeout: CONNECT_TIMEOUT
                })),
            }
        }
    }

    /// Runs the actor loop when connected to a relay server.
    ///
    /// Returns `Ok` if the actor needs to shut down.  `Err` is returned if the connection
    /// to the relay server is lost.
    #[allow(clippy::result_large_err)]
    async fn run_connected(
        &mut self,
        client: iroh_relay::client::Client,
    ) -> Result<(), RelayConnectionError> {
        trace!("Actor loop: connected to relay");
        event!(
            target: "iroh::_events::relay::connected",
            Level::DEBUG,
            url = %self.url,
            home_relay = self.is_home_relay,
        );

        let (mut client_stream, client_sink) = client.split();
        let mut client_sink = client_sink.sink_map_err(|e| e!(RunError::ClientStreamWrite, e));

        let mut state = ConnectedRelayState {
            ping_tracker: PingTracker::default(),
            last_packet_src: None,
            pong_pending: None,
            established: false,
            rate_limited: false,
            #[cfg(test)]
            test_pong: None,
        };

        // A buffer to pass through multiple datagrams at once as an optimisation.
        let mut send_datagrams_buf = Vec::with_capacity(SEND_DATAGRAM_BATCH_SIZE);

        // Regularly send pings so we know the connection is healthy.
        // The first ping will be sent immediately.
        let mut ping_interval = time::interval(PING_INTERVAL);
        ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let res = loop {
            if let Some(data) = state.pong_pending.take() {
                let fut = client_sink.send(ClientToRelayMsg::Pong(data));
                self.run_sending(fut, &mut state, &mut client_stream)
                    .await?;
            }
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    debug!("Shutdown.");
                    break Ok(());
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break Ok(());
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(peer, sender) => {
                            let has_peer = self.is_endpoint_present(&peer);
                            sender.send(has_peer).ok();
                        }
                    }
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                _ = ping_interval.tick() => {
                    let data = state.ping_tracker.new_ping();
                    let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                }
                msg = self.inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Inbox closed, shutdown.");
                        break Ok(());
                    };
                    match msg {
                        ActiveRelayMessage::SetHomeRelay(is_home) => {
                            self.set_home_relay(is_home);
                            // We are in `run_connected`, so if we just became the home
                            // relay, publish `Connected` (the `RelayActor` only sets
                            // `Connecting` on the URL change since it cannot know our
                            // actual state).
                            if is_home {
                                self.my_relay
                                    .set_status(&self.url, RelayConnectionState::Connected);
                            }
                        }
                        ActiveRelayMessage::CheckConnection { local_ips } => {
                            match client_stream.local_addr() {
                                Some(addr) if local_ips.contains(&addr.ip()) => {
                                    let data = state.ping_tracker.new_ping();
                                    let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                                }
                                Some(_) => break Err(e!(RunError::LocalIpInvalid)),
                                None => break Err(e!(RunError::LocalAddrMissing)),
                            }
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::GetLocalAddr(sender) => {
                            let addr = client_stream.local_addr();
                            sender.send(addr).ok();
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::PingServer(sender) => {
                            let data = rand::random();
                            state.test_pong = Some((data, sender));
                            let fut = client_sink.send(ClientToRelayMsg::Ping(data));
                            self.run_sending(fut, &mut state, &mut client_stream).await?;
                        }
                        #[cfg(test)]
                        ActiveRelayMessage::Hang => std::future::pending().await,
                        #[cfg(test)]
                        ActiveRelayMessage::BlockThread(until) => {
                            // Without `block_in_place` this can also stop the timers and I/O of
                            // the runtime, if this thread was the one that drives them.
                            tokio::task::block_in_place(|| {
                                until.lock().expect("poisoned").recv().ok()
                            });
                            break Err(e!(RunError::StreamClosedServer));
                        }
                    }
                }
                count = self.relay_datagrams_send.recv_many(
                    &mut send_datagrams_buf,
                    SEND_DATAGRAM_BATCH_SIZE,
                ) => {
                    if count == 0 {
                        warn!("Datagram inbox closed, shutdown");
                        break Ok(());
                    };
                    self.reset_inactive_timeout();
                    // TODO(frando): can we avoid the clone here?
                    let metrics = self.metrics.clone();
                    let packet_iter = send_datagrams_buf.drain(..).map(|item| {
                        metrics.send_relay.inc_by(item.datagrams.contents.len() as _);
                        let datagrams = match item.datagrams.segment_size {
                            Some(size) => item.datagrams.contents.len().div_ceil(usize::from(size.get())),
                            None => 1,
                        };
                        metrics.send_datagrams_relay.inc_by(datagrams as _);
                        Ok(ClientToRelayMsg::Datagrams {
                            dst_endpoint_id: item.remote_endpoint,
                            datagrams: item.datagrams,
                        })
                    });
                    let mut packet_stream = n0_future::stream::iter(packet_iter);
                    let fut = client_sink.send_all(&mut packet_stream);
                    self.run_sending(fut, &mut state, &mut client_stream).await?;
                }
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => {
                            self.handle_relay_msg(msg, &mut state);
                            // reset the ping timer, we have just received a message
                            ping_interval.reset();
                        },
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (running).");
                    break Ok(());
                }
            }
        };

        if res.is_ok() {
            self.run_closing(client_sink.close()).await;
        }

        res.map_err(|err| state.map_err(err))
    }

    /// Closes the relay connection, answering priority messages until it closes or
    /// [`CLOSE_TIMEOUT`] passes.
    async fn run_closing(&mut self, close: impl Future<Output = Result<(), RunError>>) {
        self.clear_endpoints_present();
        let mut close = pin!(time::timeout(CLOSE_TIMEOUT, close));
        loop {
            tokio::select! {
                biased;
                res = &mut close => {
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => debug!("Failed to close client sink gracefully: {err:#}"),
                        Err(_) => debug!("Relay server did not close within {CLOSE_TIMEOUT:?}."),
                    }
                    return;
                }
                Some(msg) = self.prio_inbox.recv() => {
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(_peer, sender) => {
                            sender.send(false).ok();
                        }
                    }
                }
            }
        }
    }

    fn handle_relay_msg(&mut self, msg: RelayToClientMsg, state: &mut ConnectedRelayState) {
        match msg {
            RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } => {
                trace!(len = datagrams.contents.len(), "received msg");
                // If this is a new sender, register a route for this peer.
                if state
                    .last_packet_src
                    .as_ref()
                    .map(|p| *p != remote_endpoint_id)
                    .unwrap_or(true)
                {
                    // Avoid map lookup with high throughput single peer.
                    state.last_packet_src = Some(remote_endpoint_id);
                    self.endpoints_present
                        .lock()
                        .expect("poisoned")
                        .insert(remote_endpoint_id);
                }

                if let Err(err) = self.relay_datagrams_recv.try_send(RelayRecvDatagram {
                    url: self.url.clone(),
                    src: remote_endpoint_id,
                    datagrams,
                }) {
                    warn!("Dropping received relay packet: {err:#}");
                }
            }
            RelayToClientMsg::EndpointGone(endpoint_id) => {
                self.endpoints_present
                    .lock()
                    .expect("poisoned")
                    .remove(&endpoint_id);
            }
            RelayToClientMsg::Ping(data) => state.pong_pending = Some(data),
            RelayToClientMsg::Pong(data) => {
                #[cfg(test)]
                {
                    if let Some((expected_data, sender)) = state.test_pong.take() {
                        if data == expected_data {
                            sender.send(()).ok();
                        } else {
                            state.test_pong = Some((expected_data, sender));
                        }
                    }
                }
                state.ping_tracker.pong_received(data);
                state.established = true;
            }
            RelayToClientMsg::Status(status) => match status {
                Status::Healthy => info!("Relay server reports: {status}"),
                Status::RateLimited => {
                    warn!("{status}");
                    // The relay sends this at most once per connection, but do not rely
                    // on the remote for the metric to count connections.
                    if !state.rate_limited {
                        state.rate_limited = true;
                        self.metrics.relay_conns_ratelimited.inc();
                    }
                }
                _ => warn!("Relay server reports problem: {status}"),
            },
            RelayToClientMsg::Restarting { .. } => {
                trace!("Ignoring {msg:?}")
            }
            // Deprecated variants, kept for backwards compatibility with older relay protocol versions.
            RelayToClientMsg::Health { problem } => {
                warn!("Relay server reports problem: {problem}");
            }
            _ => unreachable!(
                "got unknown RelayToClientMsg but iroh is released in sync with iroh-relay"
            ),
        }
    }

    /// Run the actor main loop while sending to the relay server.
    ///
    /// While sending the actor should not read any inboxes which will give it more things
    /// to send to the relay server.
    ///
    /// # Returns
    ///
    /// On `Err` the relay connection should be disconnected.  An `Ok` return means either
    /// the actor should shut down, consult the [`ActiveRelayActor::stop_token`] and
    /// [`ActiveRelayActor::inactive_timeout`] for this, or the send was successful.
    #[instrument(name = "tx", skip_all)]
    #[allow(clippy::result_large_err)]
    async fn run_sending<T>(
        &mut self,
        sending_fut: impl Future<Output = Result<T, RunError>>,
        state: &mut ConnectedRelayState,
        client_stream: &mut iroh_relay::client::ClientStream,
    ) -> Result<(), RelayConnectionError> {
        // we use the same time as for our ping interval
        let send_timeout = PING_INTERVAL;

        let mut timeout = pin!(time::sleep(send_timeout));
        let mut sending_fut = pin!(sending_fut);
        let res = loop {
            tokio::select! {
                biased;
                _ = self.stop_token.cancelled() => {
                    break Ok(());
                }
                _ = &mut timeout => {
                    break Err(e!(RunError::SendTimeout));
                }
                msg = self.prio_inbox.recv() => {
                    let Some(msg) = msg else {
                        warn!("Priority inbox closed, shutdown.");
                        break Ok(());
                    };
                    match msg {
                        ActiveRelayPrioMessage::HasEndpointRoute(peer, sender) => {
                            let has_peer = self.is_endpoint_present(&peer);
                            sender.send(has_peer).ok();
                        }
                    }
                }
                res = &mut sending_fut => {
                    match res {
                        Ok(_) => break Ok(()),
                        Err(err) => break Err(err),
                    }
                }
                _ = state.ping_tracker.timeout() => {
                    break Err(e!(RunError::PingTimeout));
                }
                // No need to read the inbox or datagrams to send.
                msg = client_stream.next() => {
                    let Some(msg) = msg else {
                        break Err(e!(RunError::StreamClosedServer));
                    };
                    match msg {
                        Ok(msg) => self.handle_relay_msg(msg, state),
                        Err(err) => break Err(e!(RunError::ClientStreamRead, err)),
                    }
                }
                _ = &mut self.inactive_timeout, if !self.is_home_relay => {
                    debug!("Inactive for {RELAY_INACTIVE_CLEANUP_TIME:?}, exiting (sending).");
                    break Ok(());
                }
            }
        };
        res.map_err(|err| state.map_err(err))
    }
}

/// Shared state when the [`ActiveRelayActor`] is connected to a relay server.
///
/// Common state between [`ActiveRelayActor::run_connected`] and
/// [`ActiveRelayActor::run_sending`].
#[derive(Debug)]
struct ConnectedRelayState {
    /// Tracks pings we have sent, awaits pong replies.
    ping_tracker: PingTracker,
    /// The [`EndpointId`] from whom we received the last packet.
    ///
    /// This is to avoid a slower lookup in the [`ActiveRelayActor::endpoints_present`] set
    /// when we are only communicating to a single remote endpoint.
    last_packet_src: Option<EndpointId>,
    /// A pong we need to send ASAP.
    pong_pending: Option<[u8; 8]>,
    /// Whether the connection is to be considered established.
    ///
    /// This is set to `true` once a pong was received from the server.
    established: bool,
    /// Whether the relay reported that it is rate-limiting this connection.
    ///
    /// Used to count each affected connection only once.
    rate_limited: bool,
    #[cfg(test)]
    test_pong: Option<([u8; 8], oneshot::Sender<()>)>,
}

impl ConnectedRelayState {
    fn map_err(&self, error: RunError) -> RelayConnectionError {
        if self.established {
            e!(RelayConnectionError::Established, error)
        } else {
            e!(RelayConnectionError::Handshake, error)
        }
    }
}

pub(super) enum RelayActorMessage {
    /// Closes the relay connections not originating from a local IP address.
    MaybeCloseRelaysOnRebind {
        /// The current local IP addresses.
        local_ips: Vec<IpAddr>,
    },
    NetworkChange {
        report: Report,
    },
    /// Trigger an immediate health check on all relay connections.
    ///
    /// Sent after a major network change to detect broken connections faster
    /// using RTT-based timeouts instead of the default 5s ping timeout.
    CheckConnectionAfterNetworkChange {
        /// The current local IP addresses.
        local_ips: Vec<IpAddr>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct RelaySendItem {
    /// The destination for the datagrams.
    pub(crate) remote_endpoint: EndpointId,
    /// The home relay of the remote endpoint.
    pub(crate) url: RelayUrl,
    /// One or more datagrams to send.
    pub(crate) datagrams: Datagrams,
}

pub(super) struct RelayActor {
    config: Config,
    /// Queue on which to put received datagrams.
    relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
    /// The actors managing each currently used relay server.
    ///
    /// These actors will exit when they have any inactivity.  Otherwise they will keep
    /// trying to maintain a connection to the relay server as needed.
    active_relays: BTreeMap<RelayUrl, ActiveRelayHandle>,
    /// The tasks for the [`ActiveRelayActor`]s in `active_relays` above.
    active_relay_tasks: JoinSet<()>,
    /// The running checks of the [`ActiveRelayActor`]s, see [`ActiveRelayHandle::check`].
    ///
    /// Each returns the actor it checked if that did not answer. They run in their own tasks
    /// so that no relay waits for the actor of another one.
    checks: JoinSet<Option<(RelayUrl, ActiveRelayHandle)>>,
    cancel_token: CancellationToken,
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub my_relay: HomeRelayWatch,
    pub secret_key: SecretKey,
    #[cfg(not(wasm_browser))]
    pub dns_resolver: DnsResolver,
    /// Proxy
    pub proxy_url: Option<Url>,
    /// Minimum relay protocol version allowed during negotiation for all relay connections.
    pub min_protocol_version: crate::RelayProtocolVersion,
    /// If the last net_report report, reports IPv6 to be available.
    pub ipv6_reported: Arc<AtomicBool>,
    pub tls_config: rustls::ClientConfig,
    pub metrics: Arc<SocketMetrics>,
    /// Per-relay configuration. Consulted when starting a connection to
    /// look up the auth token and any future per-relay options.
    pub relay_map: RelayMap,
}

/// Connection state of the home relay.
///
/// Published via [`HomeRelayWatch`] so that [`Endpoint::online`] and the public
/// [`Endpoint::home_relay_status`] watcher can observe the connection state.
/// This type is `pub(crate)`; the public surface lives on
/// [`crate::endpoint::RelayStatus`], and this enum is intentionally free to
/// evolve without affecting the public API.
///
/// [`Endpoint::online`]: crate::Endpoint::online
/// [`Endpoint::home_relay_status`]: crate::Endpoint::home_relay_status
#[derive(Debug, Clone)]
pub(crate) enum RelayConnectionState {
    /// Dialing or performing the relay handshake.
    Connecting,
    /// Connected and handshaked.
    Connected,
    /// Not connected. Either the connection was lost after having been
    /// established, or an attempt to connect failed.
    ///
    /// `last_failure` carries the most recent connection failure, if any. The
    /// initial transition into this state (before any attempt has produced
    /// an error) carries `None`.
    ///
    /// The `Arc` is compared by pointer identity: each new failure produces
    /// a fresh allocation, so the watcher fires on every new error.
    Disconnected {
        last_failure: Option<Arc<RelayConnectionFailure>>,
    },
}

impl RelayConnectionState {
    pub(crate) fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub(crate) fn last_failure(&self) -> Option<&RelayConnectionFailure> {
        match self {
            Self::Disconnected { last_failure } => last_failure.as_deref(),
            _ => None,
        }
    }
}

impl PartialEq for RelayConnectionState {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Connecting, Self::Connecting) | (Self::Connected, Self::Connected) => true,
            (Self::Disconnected { last_failure: a }, Self::Disconnected { last_failure: b }) => {
                match (a, b) {
                    (None, None) => true,
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

impl Eq for RelayConnectionState {}

/// A failed attempt to connect to a relay server, or a lost connection.
///
/// Contains the type-erased error, together with whatever we could classify from it
/// while the concrete error type was still at hand.
#[derive(Debug)]
pub(crate) struct RelayConnectionFailure {
    error: AnyError,
    kind: FailureKind,
}

/// Classifies the failures that retrying usually won't fix.
#[derive(Debug)]
enum FailureKind {
    /// The relay server denied our authentication.
    AuthDenied { reason: String },
    /// The relay server supports none of the protocol versions we offered.
    NoCommonProtocolVersion,
    /// Anything else, such as network errors.
    Other,
}

impl RelayConnectionFailure {
    fn new(error: RelayConnectionError) -> Self {
        Self {
            kind: FailureKind::of(&error),
            error: AnyError::from(error),
        }
    }

    /// Returns the type-erased error.
    pub(crate) fn error(&self) -> &AnyError {
        &self.error
    }

    /// Returns the reason if the relay server denied our authentication.
    pub(crate) fn auth_denied_reason(&self) -> Option<&str> {
        match &self.kind {
            FailureKind::AuthDenied { reason } => Some(reason),
            _ => None,
        }
    }

    /// Returns whether the relay server supports none of the protocol versions we offered.
    pub(crate) fn is_protocol_incompatible(&self) -> bool {
        matches!(self.kind, FailureKind::NoCommonProtocolVersion)
    }
}

impl FailureKind {
    fn of(error: &RelayConnectionError) -> Self {
        let RelayConnectionError::Dial {
            source: DialError::Connect { source, .. },
            ..
        } = error
        else {
            return Self::Other;
        };
        match source {
            ConnectError::Handshake {
                source: handshake::Error::ServerDeniedAuth { reason, .. },
                ..
            } => Self::AuthDenied {
                reason: reason.clone(),
            },
            ConnectError::NoCommonProtocolVersion { .. } => Self::NoCommonProtocolVersion,
            _ => Self::Other,
        }
    }
}

/// Shared watchable for the home relay URL and connection status.
///
/// Owned by [`RelayActor`] and cloned into each [`ActiveRelayActor`].
///
/// # Write discipline
///
/// The [`RelayActor`] writes the URL (via [`Self::set`] and [`Self::clear`]).
/// Each [`ActiveRelayActor`] updates only the status (via [`Self::set_status`]),
/// which guards against stale writes: if another relay has become home since this actor
/// was designated, the write is silently dropped. So is a write by an actor that was replaced,
/// see [`Self::stop_actor`].
#[derive(Debug, Clone)]
pub(crate) struct HomeRelayWatch {
    inner: Watchable<Option<RelayStatus>>,
    /// Held for each write, so that nothing changes between the checks of
    /// [`Self::set_status`] and its write.
    write_lock: Arc<Mutex<()>>,
    /// Once cancelled, [`Self::set_status`] on this clone does nothing.
    stop_token: CancellationToken,
}

impl Default for HomeRelayWatch {
    fn default() -> Self {
        Self {
            inner: Watchable::new(None),
            write_lock: Default::default(),
            stop_token: CancellationToken::new(),
        }
    }
}

impl HomeRelayWatch {
    /// Returns the clone for the [`ActiveRelayActor`] with this `stop_token`.
    fn for_actor(&self, stop_token: CancellationToken) -> Self {
        Self {
            stop_token,
            ..self.clone()
        }
    }

    /// Cancels the `stop_token` of an [`ActiveRelayActor`].
    ///
    /// Once this returns the actor no longer changes the status, even if its task still runs.
    fn stop_actor(&self, stop_token: &CancellationToken) {
        let _guard = self.write_lock.lock().expect("poisoned");
        stop_token.cancel();
    }

    /// Set the home relay URL and status. Used by [`RelayActor`] on relay changes.
    fn set(&self, url: RelayUrl, state: RelayConnectionState) {
        let _guard = self.write_lock.lock().expect("poisoned");
        let _ = self.inner.set(Some(RelayStatus::new(url, state)));
    }

    /// Clear the home relay (no preferred relay). Used by [`RelayActor`].
    fn clear(&self) {
        let _guard = self.write_lock.lock().expect("poisoned");
        let _ = self.inner.set(None);
    }

    /// Update the status, but only if `url` is still the current home relay.
    ///
    /// This is the only write method [`ActiveRelayActor`] should use. It prevents a
    /// demoted actor from overwriting a newer home relay's status: the [`RelayActor`]
    /// updates the URL in the watchable *before* sending `SetHomeRelay(false)`, so by
    /// the time the old actor tries to write, the URL no longer matches.
    fn set_status(&self, url: &RelayUrl, state: RelayConnectionState) {
        let _guard = self.write_lock.lock().expect("poisoned");
        if !self.stop_token.is_cancelled()
            && self.inner.get().as_ref().map(RelayStatus::url) == Some(url)
        {
            let _ = self.inner.set(Some(RelayStatus::new(url.clone(), state)));
        }
    }

    fn get(&self) -> Option<RelayStatus> {
        self.inner.get()
    }

    pub(crate) fn watch(&self) -> n0_watcher::Direct<Option<RelayStatus>> {
        self.inner.watch()
    }
}

impl RelayActor {
    pub(super) fn new(
        config: Config,
        relay_datagram_recv_queue: mpsc::Sender<RelayRecvDatagram>,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            config,
            relay_datagram_recv_queue,
            active_relays: Default::default(),
            active_relay_tasks: JoinSet::new(),
            checks: JoinSet::new(),
            cancel_token,
        }
    }

    pub(super) async fn run(
        mut self,
        mut receiver: mpsc::Receiver<RelayActorMessage>,
        mut datagram_send_channel: RelaySendReceiver,
    ) {
        let mut check_interval = time::interval(ACTOR_CHECK_INTERVAL);
        check_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        // Nothing in this loop may wait for a single relay: all relays are served from here.
        loop {
            tokio::select! {
                biased;
                _ = self.cancel_token.cancelled() => {
                    debug!("shutting down");
                    break;
                }
                Some(res) = self.active_relay_tasks.join_next() => {
                    log_active_relay_task_result(res);
                    self.reap_active_relays();
                }
                msg = receiver.recv() => {
                    let Some(msg) = msg else {
                        debug!("Inbox dropped, shutting down.");
                        break;
                    };
                    self.handle_msg(msg);
                }
                Some(res) = self.checks.join_next() => {
                    if let Ok(Some((url, handle))) = res {
                        self.replace_active_relay(url, handle);
                    }
                }
                _ = check_interval.tick() => self.check_active_relays(),
                item = datagram_send_channel.recv() => {
                    let Some(item) = item else {
                        debug!("Datagram send channel dropped, shutting down.");
                        break;
                    };
                    self.try_send_datagram(item);
                }
            }
        }

        // try shutdown
        if time::timeout(Duration::from_secs(3), self.close_all_active_relays())
            .await
            .is_err()
        {
            warn!("Failed to shut down all ActiveRelayActors");
        }
    }

    fn handle_msg(&mut self, msg: RelayActorMessage) {
        match msg {
            RelayActorMessage::NetworkChange { report } => {
                self.on_network_change(report);
            }
            RelayActorMessage::MaybeCloseRelaysOnRebind { local_ips }
            | RelayActorMessage::CheckConnectionAfterNetworkChange { local_ips } => {
                self.send_check_connection(local_ips);
            }
        }
    }

    /// Sends datagrams to the correct [`ActiveRelayActor`], or drops them if its queue is full.
    fn try_send_datagram(&mut self, item: RelaySendItem) {
        let url = item.url.clone();
        let handle = self.active_relay_handle_for_endpoint(&item.url, &item.remote_endpoint);
        match handle.datagrams_send_queue.try_send(item) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                warn!(?url, "Dropped datagram(s): ActiveRelayActor closed.");
            }
            Err(mpsc::error::TrySendError::Full(item)) => {
                // We do not want to block the datagrams for every other relay on this one.
                // Instead we let noq handle this as a lost datagram.
                let datagrams = item.datagrams.segment_size.map_or(1, |size| {
                    item.datagrams.contents.len().div_ceil(size.get().into())
                });
                self.config
                    .metrics
                    .send_relay_queue_full
                    .inc_by(datagrams as _);
                trace!(
                    ?url,
                    "Dropped datagram(s): ActiveRelayActor send queue full."
                );
            }
        }
    }

    fn on_network_change(&mut self, report: Report) {
        let prev = self.config.my_relay.get();
        let prev_url = prev.as_ref().map(RelayStatus::url);
        if report.preferred_relay.as_ref() == prev_url {
            // No change.
            return;
        }

        if let Some(relay_url) = report.preferred_relay {
            self.config.metrics.relay_home_change.inc();

            // On change, notify all currently connected relay servers and
            // start connecting to our home relay if we are not already.
            info!("home is now relay {}, was {:?}", relay_url, prev_url);
            // Publish `Connecting` initially. If an `ActiveRelayActor` already
            // exists for this URL it will republish its actual status (e.g.
            // `Connected`) when it receives the `SetHomeRelay(true)` message
            // sent below.
            self.config
                .my_relay
                .set(relay_url.clone(), RelayConnectionState::Connecting);
            self.set_home_relay(Some(relay_url));
        } else {
            self.config.my_relay.clear();
            self.set_home_relay(None);
        }
    }

    fn set_home_relay(&mut self, home_url: Option<RelayUrl>) {
        self.send_home_relay(home_url.as_ref());
        // Ensure we have an ActiveRelayActor for the current home relay.
        if let Some(home_url) = home_url {
            self.active_relay_handle(home_url);
        }
    }

    /// Tells every [`ActiveRelayActor`] whether it is the home relay.
    fn send_home_relay(&self, home_url: Option<&RelayUrl>) {
        for (url, handle) in &self.active_relays {
            let is_preferred = Some(url) == home_url;
            handle.try_send(ActiveRelayMessage::SetHomeRelay(is_preferred));
        }
    }

    /// Returns the handle for the [`ActiveRelayActor`] to reach `remote_endpoint`.
    ///
    /// The endpoint is expected to be reachable on `url`, but if no [`ActiveRelayActor`] for
    /// `url` exists but another existing [`ActiveRelayActor`] already knows about the endpoint,
    /// that other endpoint is used.
    fn active_relay_handle_for_endpoint(
        &mut self,
        url: &RelayUrl,
        remote_endpoint: &EndpointId,
    ) -> ActiveRelayHandle {
        if let Some(handle) = self.active_relays.get(url) {
            return handle.clone();
        }

        // If we don't have an open connection to the remote endpoint's home relay, see if
        // we have an open connection to a relay endpoint where we'd heard from that peer
        // already.  E.g. maybe they dialed our home relay recently.
        let found_relay = self
            .active_relays
            .iter()
            .find(|(_url, handle)| handle.has_endpoint_route(remote_endpoint))
            .map(|(url, _handle)| url.clone());
        let url = found_relay.unwrap_or(url.clone());
        self.active_relay_handle(url)
    }

    /// Returns the handle of the [`ActiveRelayActor`].
    fn active_relay_handle(&mut self, url: RelayUrl) -> ActiveRelayHandle {
        match self.active_relays.get(&url) {
            Some(e) => e.clone(),
            None => {
                let handle = self.start_active_relay(url.clone());
                if Some(&url) == self.config.my_relay.get().as_ref().map(RelayStatus::url)
                    && let Err(err) = handle
                        .inbox_addr
                        .try_send(ActiveRelayMessage::SetHomeRelay(true))
                {
                    error!("Home relay not set, send to new actor failed: {err:#}.");
                }
                self.active_relays.insert(url, handle.clone());
                self.log_active_relay();
                handle
            }
        }
    }

    fn start_active_relay(&mut self, url: RelayUrl) -> ActiveRelayHandle {
        debug!(?url, "Adding relay connection");

        let auth_token = self
            .config
            .relay_map
            .get(&url)
            .and_then(|cfg| cfg.auth_token.clone());
        let connection_opts = RelayConnectionOptions {
            secret_key: self.config.secret_key.clone(),
            #[cfg(not(wasm_browser))]
            dns_resolver: self.config.dns_resolver.clone(),
            proxy_url: self.config.proxy_url.clone(),
            min_protocol_version: self.config.min_protocol_version,
            prefer_ipv6: self.config.ipv6_reported.clone(),
            tls_config: self.config.tls_config.clone(),
            auth_token,
        };

        // TODO: Replace 64 with PER_CLIENT_SEND_QUEUE_DEPTH once that's unused
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(64);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(32);
        let (inbox_tx, inbox_rx) = mpsc::channel(64);
        let stop_token = self.cancel_token.child_token();
        let span = info_span!("active-relay", %url);
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send: send_datagram_rx,
            relay_datagrams_recv: self.relay_datagram_recv_queue.clone(),
            connection_opts,
            stop_token: stop_token.clone(),
            metrics: self.config.metrics.clone(),
            my_relay: self.config.my_relay.clone(),
        };
        let actor = ActiveRelayActor::new(opts);
        let endpoints_present = actor.endpoints_present.clone();
        let task = self.active_relay_tasks.spawn(
            async move {
                actor.run().await;
            }
            .instrument(span),
        );
        let handle = ActiveRelayHandle {
            task,
            stop_token,
            endpoints_present,
            prio_inbox_addr: prio_inbox_tx,
            inbox_addr: inbox_tx,
            datagrams_send_queue: send_datagram_tx,
        };
        self.log_active_relay();
        handle
    }

    /// Sends a [`ActiveRelayMessage::CheckConnection`] to all active relays.
    ///
    /// Any relay connection originating from an address that's not known to be currently a
    /// local IP address will be closed.  All the other relay connections are pinged.
    fn send_check_connection(&self, local_ips: Vec<IpAddr>) {
        for handle in self.active_relays.values() {
            let local_ips = local_ips.clone();
            handle.try_send(ActiveRelayMessage::CheckConnection { local_ips });
        }
        self.log_active_relay();
    }

    /// Starts a check of every [`ActiveRelayActor`].
    ///
    /// Also repeats which relay is the home relay, in case an actor's inbox was full when
    /// that changed.
    fn check_active_relays(&mut self) {
        let home = self.config.my_relay.get();
        self.send_home_relay(home.as_ref().map(RelayStatus::url));
        let id = self.config.secret_key.public();
        for (url, handle) in &self.active_relays {
            let (url, handle) = (url.clone(), handle.clone());
            self.checks
                .spawn(async move { (!handle.check(id).await).then_some((url, handle)) });
        }
    }

    /// Replaces an [`ActiveRelayActor`] that did not answer a check.
    ///
    /// The home relay gets a new actor right away, other relays get one when they are next
    /// needed. This does not wait for the old task to end: it never does if it blocks its
    /// thread.
    fn replace_active_relay(&mut self, url: RelayUrl, unresponsive: ActiveRelayHandle) {
        let is_current = self.active_relays.get(&url).is_some_and(|handle| {
            handle
                .prio_inbox_addr
                .same_channel(&unresponsive.prio_inbox_addr)
        });
        if !is_current {
            return;
        }
        // Not the whole URL, which can contain credentials.
        let relay = url.host_str().unwrap_or_default();
        warn!(%relay, "Relay actor did not answer for {ACTOR_CHECK_TIMEOUT:?}, replacing it");
        self.config.metrics.relay_actors_replaced.inc();
        self.config.my_relay.stop_actor(&unresponsive.stop_token);
        unresponsive.task.abort();
        self.active_relays.remove(&url);
        self.reap_active_relays();
    }

    /// Cleans up [`ActiveRelayActor`]s which have stopped running.
    fn reap_active_relays(&mut self) {
        self.active_relays
            .retain(|_url, handle| !handle.inbox_addr.is_closed());

        // Make sure home relay exists
        if let Some(status) = self.config.my_relay.get() {
            self.active_relay_handle(status.url().clone());
        }
        self.log_active_relay();
    }

    /// Stops all [`ActiveRelayActor`]s and awaits for them to finish.
    async fn close_all_active_relays(&mut self) {
        self.cancel_token.cancel();
        let mut tasks = std::mem::take(&mut self.active_relay_tasks);
        // Drain instead of `join_all`, which panics on any `JoinError`.
        while let Some(res) = tasks.join_next().await {
            log_active_relay_task_result(res);
        }

        self.log_active_relay();
    }

    fn log_active_relay(&self) {
        debug!("{} active relay conns{}", self.active_relays.len(), {
            let mut s = String::new();
            if !self.active_relays.is_empty() {
                s += ":";
                for endpoint in self.active_relay_sorted() {
                    s += &format!(" relay-{endpoint}");
                }
            }
            s
        });
    }

    fn active_relay_sorted(&self) -> impl Iterator<Item = RelayUrl> + use<> {
        let mut ids: Vec<_> = self.active_relays.keys().cloned().collect();
        ids.sort();

        ids.into_iter()
    }
}

/// Reports how one [`ActiveRelayActor`] task ended, in the run loop and on shutdown.
fn log_active_relay_task_result(res: Result<(), JoinError>) {
    match res {
        Ok(()) => (),
        Err(err) if err.is_panic() => error!("ActiveRelayActor task panicked: {err:#?}"),
        // On shutdown, or after `RelayActor::replace_active_relay`, which logs a warning.
        Err(err) if err.is_cancelled() => debug!("ActiveRelayActor cancelled: {err:#?}"),
        Err(err) => error!("ActiveRelayActor failed: {err:#?}"),
    }
}

/// Handle to one [`ActiveRelayActor`].
#[derive(Debug, Clone)]
struct ActiveRelayHandle {
    task: AbortHandle,
    stop_token: CancellationToken,
    endpoints_present: EndpointsPresent,
    prio_inbox_addr: mpsc::Sender<ActiveRelayPrioMessage>,
    inbox_addr: mpsc::Sender<ActiveRelayMessage>,
    datagrams_send_queue: mpsc::Sender<RelaySendItem>,
}

impl ActiveRelayHandle {
    /// Queues a message, or drops it if the inbox is full.
    ///
    /// An actor does not read its inbox while it sends to a slow relay, which is no reason to
    /// replace it. With a full inbox it has plenty of connection checks to do already, and
    /// [`RelayActor::check_active_relays`] repeats [`ActiveRelayMessage::SetHomeRelay`].
    fn try_send(&self, msg: ActiveRelayMessage) {
        if let Err(mpsc::error::TrySendError::Full(msg)) = self.inbox_addr.try_send(msg) {
            // Not the whole message, which can contain the local IP addresses.
            let kind: &'static str = msg.into();
            debug!(kind, "Dropped message: ActiveRelayActor inbox full.");
        }
    }

    /// Returns whether the relay has a route to `endpoint`. A stopped actor has none.
    fn has_endpoint_route(&self, endpoint: &EndpointId) -> bool {
        !self.prio_inbox_addr.is_closed()
            && self
                .endpoints_present
                .lock()
                .expect("poisoned")
                .contains(endpoint)
    }

    /// Returns whether the actor answers within [`ACTOR_CHECK_TIMEOUT`], or has stopped.
    ///
    /// Asks for a route, to `id`. Only that an answer comes matters: an actor answers this in
    /// all its states, also while it dials or sends to a slow relay.
    async fn check(&self, id: EndpointId) -> bool {
        let answered = async {
            let (tx, rx) = oneshot::channel();
            let msg = ActiveRelayPrioMessage::HasEndpointRoute(id, tx);
            self.prio_inbox_addr.send(msg).await.ok();
            rx.await.ok();
        };
        // In steps, so that a stall of the whole runtime counts as one step at most and does
        // not make every actor look hung.
        let timed_out = async {
            for _ in 0..5 {
                time::sleep(ACTOR_CHECK_TIMEOUT / 5).await;
            }
        };
        tokio::select! {
            biased;
            _ = answered => true,
            _ = timed_out => false,
        }
    }
}

/// A single datagram received from a relay server.
///
/// This could be either a QUIC or DISCO packet.
#[derive(Debug)]
pub(crate) struct RelayRecvDatagram {
    pub(crate) url: RelayUrl,
    pub(crate) src: EndpointId,
    pub(crate) datagrams: Datagrams,
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    use iroh_base::{EndpointId, RelayUrl, SecretKey};
    use iroh_relay::{
        PingTracker,
        protos::relay::Datagrams,
        tls::{CaTlsConfig, default_provider},
    };
    use n0_error::{AnyError as Error, Result, StackResultExt, StdResultExt};
    use n0_tracing_test::traced_test;
    use tokio::sync::{mpsc, oneshot};
    use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
    use tracing::{Instrument, info, info_span};

    use super::{
        ACTOR_CHECK_INTERVAL, ACTOR_CHECK_TIMEOUT, ActiveRelayActor, ActiveRelayActorOptions,
        ActiveRelayHandle, ActiveRelayMessage, ActiveRelayPrioMessage, Config,
        RELAY_INACTIVE_CLEANUP_TIME, RelayActor, RelayActorMessage, RelayConnectionOptions,
        RelayMap, RelayRecvDatagram, RelaySendItem, RelaySendReceiver, Report,
        UNDELIVERABLE_DATAGRAM_TIMEOUT,
    };
    use crate::{dns::DnsResolver, metrics::SocketMetrics, test_utils};

    /// Abort stands in for the runtime drop that triggers this in the wild:
    /// `join_next` yields a cancelled `JoinError` either way.
    #[tokio::test]
    #[traced_test]
    async fn close_all_active_relays_survives_a_cancelled_task() {
        let (relay_datagram_recv_queue, _recv_rx) = mpsc::channel(1);
        let config = Config {
            my_relay: Default::default(),
            secret_key: SecretKey::from_bytes(&[0u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            min_protocol_version: crate::RelayProtocolVersion::OLDEST,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map: RelayMap::empty(),
        };
        let mut actor =
            RelayActor::new(config, relay_datagram_recv_queue, CancellationToken::new());

        let handle = actor.active_relay_tasks.spawn(std::future::pending::<()>());
        handle.abort();

        // Panicked with `join_all`.
        actor.close_all_active_relays().await;

        assert!(actor.active_relay_tasks.is_empty());
        assert!(logs_contain("ActiveRelayActor cancelled"));
    }

    #[tokio::test]
    async fn no_preferred_relay_demotes_home_relay() {
        let (relay_datagram_recv_queue, _recv_rx) = mpsc::channel(1);
        let config = Config {
            my_relay: Default::default(),
            secret_key: SecretKey::from_bytes(&[0u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map: RelayMap::empty(),
            min_protocol_version: crate::RelayProtocolVersion::OLDEST,
        };
        let mut actor =
            RelayActor::new(config, relay_datagram_recv_queue, CancellationToken::new());
        let url: RelayUrl = "https://relay.invalid".parse().unwrap();
        let (prio_inbox_addr, _prio_inbox_rx) = mpsc::channel(1);
        let (inbox_addr, mut inbox_rx) = mpsc::channel(1);
        let (datagrams_send_queue, _datagrams_send_rx) = mpsc::channel(1);
        let handle = ActiveRelayHandle {
            task: actor.active_relay_tasks.spawn(std::future::pending()),
            stop_token: CancellationToken::new(),
            endpoints_present: Default::default(),
            prio_inbox_addr,
            inbox_addr,
            datagrams_send_queue,
        };
        actor.active_relays.insert(url.clone(), handle);

        let report = Report {
            preferred_relay: Some(url.clone()),
            ..Default::default()
        };
        actor.on_network_change(report);
        let msg = inbox_rx.try_recv();
        assert!(
            matches!(msg, Ok(ActiveRelayMessage::SetHomeRelay(true))),
            "{msg:?}"
        );

        actor.on_network_change(Report::default());
        assert_eq!(actor.config.my_relay.get(), None);
        let msg = inbox_rx.try_recv();
        assert!(
            matches!(msg, Ok(ActiveRelayMessage::SetHomeRelay(false))),
            "{msg:?}"
        );

        // A change that finds the inbox full is repeated by the next check.
        let full = ActiveRelayMessage::SetHomeRelay(false);
        actor.active_relays[&url].inbox_addr.try_send(full).unwrap();
        let report = Report {
            preferred_relay: Some(url),
            ..Default::default()
        };
        actor.on_network_change(report);
        inbox_rx.try_recv().unwrap();
        assert!(inbox_rx.try_recv().is_err());
        actor.check_active_relays();
        let msg = inbox_rx.try_recv();
        assert!(
            matches!(msg, Ok(ActiveRelayMessage::SetHomeRelay(true))),
            "{msg:?}"
        );
    }

    /// Starts a new [`ActiveRelayActor`].
    #[allow(clippy::too_many_arguments)]
    fn start_active_relay_actor(
        secret_key: SecretKey,
        stop_token: CancellationToken,
        url: RelayUrl,
        prio_inbox_rx: mpsc::Receiver<ActiveRelayPrioMessage>,
        inbox_rx: mpsc::Receiver<ActiveRelayMessage>,
        relay_datagrams_send: mpsc::Receiver<RelaySendItem>,
        relay_datagrams_recv: mpsc::Sender<RelayRecvDatagram>,
        metrics: Arc<SocketMetrics>,
        span: tracing::Span,
    ) -> AbortOnDropHandle<()> {
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send,
            relay_datagrams_recv,
            connection_opts: RelayConnectionOptions {
                secret_key,
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                min_protocol_version: crate::RelayProtocolVersion::OLDEST,
                prefer_ipv6: Arc::new(AtomicBool::new(true)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
            },
            stop_token,
            metrics,
            my_relay: Default::default(),
        };
        let task = tokio::spawn(ActiveRelayActor::new(opts).run().instrument(span));
        AbortOnDropHandle::new(task)
    }

    /// Starts an [`ActiveRelayActor`] as an "iroh echo endpoint".
    ///
    /// This actor will connect to the relay server, pretending to be an iroh endpoint, and echo
    /// back any datagram it receives from the relay.  This is used by the
    /// [`ActiveRelayActor`] under test to check connectivity works.
    fn start_echo_endpoint(relay_url: RelayUrl) -> (EndpointId, AbortOnDropHandle<()>) {
        start_echo_endpoint_with_key(SecretKey::from_bytes(&[8u8; 32]), relay_url)
    }

    fn start_echo_endpoint_with_key(
        secret_key: SecretKey,
        relay_url: RelayUrl,
    ) -> (EndpointId, AbortOnDropHandle<()>) {
        let (recv_datagram_tx, mut recv_datagram_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let actor_task = start_active_relay_actor(
            secret_key.clone(),
            cancel_token.clone(),
            relay_url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            recv_datagram_tx,
            Default::default(),
            info_span!("echo-endpoint"),
        );
        let echo_task = tokio::spawn({
            let relay_url = relay_url.clone();
            async move {
                loop {
                    let datagram = recv_datagram_rx.recv().await;
                    if let Some(recv) = datagram {
                        let RelayRecvDatagram {
                            url: _,
                            src,
                            datagrams,
                        } = recv;
                        info!(from = %src.fmt_short(), "Received datagram");
                        let send = RelaySendItem {
                            remote_endpoint: src,
                            url: relay_url.clone(),
                            datagrams,
                        };
                        send_datagram_tx.send(send).await.ok();
                    }
                }
            }
            .instrument(info_span!("echo-task"))
        });
        let echo_task = AbortOnDropHandle::new(echo_task);
        let supervisor_task = tokio::spawn(async move {
            let _guard = cancel_token.drop_guard();
            // move the inboxes here so it is not dropped, as this stops the actor.
            let _prio_inbox_tx = prio_inbox_tx;
            let _inbox_tx = inbox_tx;
            tokio::select! {
                biased;
                _ = actor_task => (),
                _ = echo_task => (),
            };
        });
        let supervisor_task = AbortOnDropHandle::new(supervisor_task);
        (secret_key.public(), supervisor_task)
    }

    /// Sends a message to the echo endpoint, receives the response.
    ///
    /// This takes care of retry and timeout.  Because we don't know when both the
    /// endpoint-under-test and the echo endpoint will be ready and datagrams aren't queued to send
    /// forever, we have to retry a few times.
    async fn send_recv_echo(
        item: RelaySendItem,
        tx: &mpsc::Sender<RelaySendItem>,
        rx: &mut mpsc::Receiver<RelayRecvDatagram>,
    ) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async move {
            loop {
                let res = tokio::time::timeout(UNDELIVERABLE_DATAGRAM_TIMEOUT, async {
                    tx.send(item.clone()).await.std_context("send item")?;
                    let RelayRecvDatagram {
                        url: _,
                        src: _,
                        datagrams,
                    } = rx.recv().await.unwrap();

                    assert_eq!(datagrams, item.datagrams);

                    Ok::<_, Error>(())
                })
                .await;
                if res.is_ok() {
                    break;
                }
            }
        })
        .await
        .expect("overall timeout exceeded");
        Ok(())
    }

    /// Starts a [`RelayActor`] and returns its inbox, both datagram queues and its task.
    fn setup_relay_actor(
        metrics: Arc<SocketMetrics>,
    ) -> (
        mpsc::Sender<RelayActorMessage>,
        mpsc::Sender<RelaySendItem>,
        mpsc::Receiver<RelayRecvDatagram>,
        AbortOnDropHandle<()>,
    ) {
        let (datagram_recv_tx, datagram_recv_rx) = mpsc::channel(16);
        let config = Config {
            my_relay: Default::default(),
            secret_key: SecretKey::from_bytes(&[1u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            min_protocol_version: crate::RelayProtocolVersion::OLDEST,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics,
            relay_map: RelayMap::empty(),
        };
        let actor = RelayActor::new(config, datagram_recv_tx, CancellationToken::new());
        let (msg_tx, msg_rx) = mpsc::channel(128);
        let (datagram_send_tx, receiver) = mpsc::channel(256);
        let datagram_send_rx = RelaySendReceiver {
            receiver,
            space: Default::default(),
        };
        let task = AbortOnDropHandle::new(tokio::spawn(actor.run(msg_rx, datagram_send_rx)));
        (msg_tx, datagram_send_tx, datagram_recv_rx, task)
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_reconnect() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, mut datagram_recv_rx) = mpsc::channel(16);
        let (send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let metrics = Arc::new(SocketMetrics::default());
        let task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx.clone(),
            metrics.clone(),
            info_span!("actor-under-test"),
        );

        // Send a datagram to our echo endpoint.
        info!("first echo");
        let hello_send_item = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url.clone(),
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, triggering a ping but no reconnect.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;

        let local_addr = rx
            .await
            .std_context("wait for local addr msg")?
            .context("no local addr")?;
        info!(?local_addr, "check connection with addr");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: vec![local_addr.ip()],
            })
            .await
            .std_context("send check connection message")?;

        // Sync the ActiveRelayActor. Ping blocks it and we want to be sure it has handled
        // another inbox message before continuing.
        let (tx, rx) = oneshot::channel();
        inbox_tx
            .send(ActiveRelayMessage::GetLocalAddr(tx))
            .await
            .std_context("send get local addr msg")?;
        rx.await.std_context("recv send local addr msg")?;

        // Echo should still work.
        info!("second echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Now ask to check the connection, this will reconnect without pinging because we
        // do not supply any "valid" local IP addresses.
        info!("check connection");
        inbox_tx
            .send(ActiveRelayMessage::CheckConnection {
                local_ips: Vec::new(),
            })
            .await
            .std_context("send check connection msg")?;

        // Give some time to reconnect, mostly to sort logs rather than functional.
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Echo should still work.
        info!("third echo");
        send_recv_echo(
            hello_send_item.clone(),
            &send_datagram_tx,
            &mut datagram_recv_rx,
        )
        .await?;

        // Shut down the actor.
        cancel_token.cancel();
        task.await.std_context("wait for task to finish")?;

        // The actor connected once at startup and once more after the connection check
        // failed.
        assert_eq!(metrics.relay_conns_success.get(), 2);
        assert_eq!(
            metrics.relay_conns_closed.get(),
            2,
            "the connections are counted as closed once the actor stops"
        );

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_active_relay_inactive() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;

        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let metrics = Arc::new(SocketMetrics::default());
        let mut task = start_active_relay_actor(
            secret_key,
            cancel_token.clone(),
            relay_url,
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            metrics.clone(),
            info_span!("actor-under-test"),
        );

        // Wait until the actor is connected to the relay server.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;

        assert_eq!(metrics.relay_conns_success.get(), 1);
        assert_eq!(
            metrics.relay_conns_closed.get(),
            0,
            "the connection is only counted as closed once it is gone"
        );

        // We now have an idling ActiveRelayActor.  If we advance time just a little it
        // should stay alive.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME / 2");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME / 2).await;
        tokio::time::resume();

        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err(),
            "actor task terminated"
        );

        // If we advance time a lot it should finish.
        info!("Stepping time forwards by RELAY_INACTIVE_CLEANUP_TIME");
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME).await;
        tokio::time::resume();

        // We resume time for these timeouts, as there's actual I/O happening,
        // for example closing the TCP stream, so we actually need the tokio
        // runtime to idle a bit while the kernel is doing its thing.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .is_ok(),
            "actor task still running"
        );

        // The actor may have reconnected while we advanced time, because a ping to the relay
        // server can time out while time is frozen, so we do not assert an exact count here.
        assert_eq!(
            metrics.relay_conns_closed.get(),
            metrics.relay_conns_success.get(),
            "all connections are counted as closed once the actor stops"
        );

        cancel_token.cancel();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn undialable_relay_does_not_stall_relay_actor_on_network_changes() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());
        let (msg_tx, datagram_send_tx, mut datagram_recv_rx, _task) =
            setup_relay_actor(Default::default());
        let undialable = RelaySendItem {
            remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
            url: "x://h/".parse().unwrap(),
            datagrams: Datagrams::from(b"lost"),
        };
        datagram_send_tx
            .send(undialable)
            .await
            .std_context("relay actor alive")?;
        let hello = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url,
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(hello.clone(), &datagram_send_tx, &mut datagram_recv_rx).await?;

        for _ in 0..100 {
            assert!(
                msg_tx.send(check_connection()).await.is_ok(),
                "relay actor alive"
            );
        }

        send_recv_echo(hello, &datagram_send_tx, &mut datagram_recv_rx).await
    }

    #[tokio::test(start_paused = true)]
    #[traced_test]
    async fn undialable_relay_actor_exits_when_inactive() -> Result {
        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (_inbox_tx, inbox_rx) = mpsc::channel(16);
        let task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            CancellationToken::new(),
            "x://h/".parse().unwrap(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );
        tokio::time::timeout(RELAY_INACTIVE_CLEANUP_TIME * 2, task)
            .await
            .std_context("actor task still running")?
            .std_context("actor task failed")?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn active_relay_answers_routes_and_exits_when_server_ignores_close() -> Result {
        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let server_addr = server.https_addr().context("no https addr")?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy_url: RelayUrl = format!("https://{}", listener.local_addr()?)
            .parse()
            .unwrap();
        let (freeze_tx, freeze_rx) = oneshot::channel::<()>();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await?;
            let mut server = tokio::net::TcpStream::connect(server_addr).await?;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                _ = freeze_rx => {}
            }
            Ok::<_, std::io::Error>((client, server))
        });

        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let stop = CancellationToken::new();
        let task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            stop.clone(),
            proxy_url,
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;

        freeze_tx.send(()).ok();
        let _frozen_streams = proxy
            .await
            .std_context("proxy task failed")?
            .std_context("proxy io failed")?;
        stop.cancel();

        let (tx, rx) = oneshot::channel();
        let peer = SecretKey::from_bytes(&[2u8; 32]).public();
        prio_inbox_tx
            .send(ActiveRelayPrioMessage::HasEndpointRoute(peer, tx))
            .await
            .std_context("actor gone")?;
        let has_route = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .std_context("no route reply while closing")?
            .std_context("route query dropped")?;
        assert!(!has_route);

        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .std_context("actor task still running")?
            .std_context("actor task failed")?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn undialable_relay_does_not_block_datagrams_to_other_relays() -> Result {
        let (_relay_map, relay_url, _server) = test_utils::run_relay_server().await?;
        let (peer_endpoint, _echo_endpoint_task) = start_echo_endpoint(relay_url.clone());
        let metrics = Arc::new(SocketMetrics::default());
        let (_msg_tx, datagram_send_tx, mut datagram_recv_rx, _task) =
            setup_relay_actor(metrics.clone());
        let hello = RelaySendItem {
            remote_endpoint: peer_endpoint,
            url: relay_url,
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(hello.clone(), &datagram_send_tx, &mut datagram_recv_rx).await?;

        let undialable = RelaySendItem {
            remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
            url: "foo://x/".parse().unwrap(),
            datagrams: Datagrams::from(b"lost"),
        };
        for _ in 0..100 {
            datagram_send_tx
                .send(undialable.clone())
                .await
                .std_context("relay actor alive")?;
        }

        tokio::time::timeout(
            UNDELIVERABLE_DATAGRAM_TIMEOUT,
            send_recv_echo(hello, &datagram_send_tx, &mut datagram_recv_rx),
        )
        .await
        .std_context("datagrams to the working relay stalled")??;
        assert!(metrics.send_relay_queue_full.get() > 0);
        Ok(())
    }

    #[tokio::test]
    async fn test_ping_tracker() {
        tokio::time::pause();
        let mut tracker = PingTracker::default();

        let ping0 = tracker.new_ping();

        let res = tokio::time::timeout(Duration::from_secs(1), tracker.timeout()).await;
        assert!(res.is_err(), "no ping timeout has elapsed yet");

        tracker.pong_received(ping0);
        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping completed before timeout");

        let _ping1 = tracker.new_ping();

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout should have happened");

        let _ping2 = tracker.new_ping();

        tokio::time::sleep(Duration::from_secs(10)).await;
        let res = tokio::time::timeout(Duration::from_millis(1), tracker.timeout()).await;
        assert!(res.is_ok(), "ping timeout happened in the past");

        let res = tokio::time::timeout(Duration::from_secs(10), tracker.timeout()).await;
        assert!(res.is_err(), "ping timeout should only happen once");
    }

    #[tokio::test]
    #[traced_test]
    async fn test_prio_inbox_answered_during_backoff() {
        tokio::time::pause();
        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let peer = SecretKey::from_bytes(&[2u8; 32]).public();
        let url: RelayUrl = "https://relay.invalid".parse().unwrap();
        let (prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (_inbox_tx, inbox_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (recv_datagram_tx, _recv_datagram_rx) = mpsc::channel(16);
        let opts = ActiveRelayActorOptions {
            url,
            prio_inbox_: prio_inbox_rx,
            inbox: inbox_rx,
            relay_datagrams_send: send_datagram_rx,
            relay_datagrams_recv: recv_datagram_tx,
            connection_opts: RelayConnectionOptions {
                secret_key,
                dns_resolver: DnsResolver::new(),
                proxy_url: None,
                min_protocol_version: crate::RelayProtocolVersion::OLDEST,
                prefer_ipv6: Arc::new(AtomicBool::new(true)),
                tls_config: CaTlsConfig::insecure_skip_verify()
                    .client_config(default_provider())
                    .expect("infallible"),
                auth_token: None,
            },
            stop_token: CancellationToken::new(),
            metrics: Default::default(),
            my_relay: Default::default(),
        };
        let mut actor = ActiveRelayActor::new(opts);

        let backoff = tokio::spawn(async move {
            let keep_running = actor.sleep_backoff(Duration::from_secs(10)).await;
            (actor, keep_running)
        });

        // Query the actor while it waits out the backoff delay. The reply must
        // arrive well before the delay elapses; before the backoff wait
        // serviced the priority inbox, this reply only arrived after the
        // remaining backoff delay (up to 16s).
        let (tx, rx) = oneshot::channel();
        prio_inbox_tx
            .send(ActiveRelayPrioMessage::HasEndpointRoute(peer, tx))
            .await
            .expect("actor alive");
        let reply = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .expect("no reply within 1s of a 10s backoff")
            .expect("sender dropped");
        assert!(!reply, "a disconnected relay has no endpoint routes");

        // The backoff itself still runs to completion.
        let (_actor, keep_running) = backoff.await.expect("backoff task panicked");
        assert!(keep_running, "backoff should complete normally");
    }

    #[test]
    fn test_home_relay_watch_url_guard() {
        use super::{HomeRelayWatch, RelayConnectionState};
        use crate::endpoint::RelayStatus;

        let watch = HomeRelayWatch::default();
        let a: RelayUrl = "https://a.example.com".parse().unwrap();
        let b: RelayUrl = "https://b.example.com".parse().unwrap();

        // Actor A becomes home and connects
        watch.set(a.clone(), RelayConnectionState::Connecting);
        watch.set_status(&a, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(a.clone(), RelayConnectionState::Connected)),
        );

        // RelayActor migrates home to B
        watch.set(b.clone(), RelayConnectionState::Connecting);

        // Old actor A tries to write -- rejected because URL changed
        watch.set_status(
            &a,
            RelayConnectionState::Disconnected { last_failure: None },
        );
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(
                b.clone(),
                RelayConnectionState::Connecting
            )),
        );

        // Actor B writes normally
        watch.set_status(&b, RelayConnectionState::Connected);
        assert_eq!(
            watch.get(),
            Some(RelayStatus::new(b, RelayConnectionState::Connected)),
        );
    }
    /// A TCP proxy in front of a relay server that can go silent.
    ///
    /// Once frozen it forwards nothing in either direction, but keeps every
    /// connection open and keeps reading what the client sends, so the client's
    /// kernel sees its writes acknowledged. This is what a relay path looks like
    /// to a client when the relay stops answering without closing the TCP flow.
    struct FreezableProxy {
        url: RelayUrl,
        frozen: Arc<AtomicBool>,
        _task: AbortOnDropHandle<()>,
    }

    impl FreezableProxy {
        async fn start(target: std::net::SocketAddr) -> Self {
            use std::sync::atomic::Ordering;

            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let frozen = Arc::new(AtomicBool::new(false));

            async fn pipe(
                mut from: tokio::net::tcp::OwnedReadHalf,
                mut to: tokio::net::tcp::OwnedWriteHalf,
                frozen: Arc<AtomicBool>,
            ) {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = match from.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ if frozen.load(Ordering::SeqCst) => {
                            // A silent path delivers no FIN or RST either.
                            let _keep_open = to;
                            return std::future::pending().await;
                        }
                        _ => return,
                    };
                    if frozen.load(Ordering::SeqCst) {
                        // Swallow the bytes: acknowledged, never delivered. Keep
                        // `to` alive so the peer sees no FIN either.
                        continue;
                    }
                    if to.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }

            let task = tokio::spawn({
                let frozen = frozen.clone();
                async move {
                    let mut conns = tokio::task::JoinSet::new();
                    loop {
                        let Ok((client, _)) = listener.accept().await else {
                            return;
                        };
                        let Ok(server) = tokio::net::TcpStream::connect(target).await else {
                            continue;
                        };
                        let (client_read, client_write) = client.into_split();
                        let (server_read, server_write) = server.into_split();
                        conns.spawn(pipe(client_read, server_write, frozen.clone()));
                        conns.spawn(pipe(server_read, client_write, frozen.clone()));
                    }
                }
            });
            Self {
                url: format!("https://127.0.0.1:{port}").parse().unwrap(),
                frozen,
                _task: AbortOnDropHandle::new(task),
            }
        }

        fn freeze(&self) {
            self.frozen.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// An idle, non-home relay connection exits after `RELAY_INACTIVE_CLEANUP_TIME`
    /// and closes its WebSocket on the way out. If the relay stops answering just
    /// then, that close must not hold the actor forever: the actor has to finish so
    /// that its inboxes close and the [`RelayActor`] stops waiting on it.
    #[tokio::test]
    #[traced_test]
    async fn inactive_relay_exits_when_relay_never_answers_close() -> Result {
        let (_relay_map, _relay_url, server) = test_utils::run_relay_server().await?;
        let proxy = FreezableProxy::start(server.https_addr().unwrap()).await;

        let (datagram_recv_tx, _datagram_recv_rx) = mpsc::channel(16);
        let (_send_datagram_tx, send_datagram_rx) = mpsc::channel(16);
        let (_prio_inbox_tx, prio_inbox_rx) = mpsc::channel(8);
        let (inbox_tx, inbox_rx) = mpsc::channel(16);
        let cancel_token = CancellationToken::new();
        let mut task = start_active_relay_actor(
            SecretKey::from_bytes(&[1u8; 32]),
            cancel_token.clone(),
            proxy.url.clone(),
            prio_inbox_rx,
            inbox_rx,
            send_datagram_rx,
            datagram_recv_tx,
            Default::default(),
            info_span!("actor-under-test"),
        );

        // Wait until the actor is connected to the relay server.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                inbox_tx.send(ActiveRelayMessage::PingServer(tx)).await.ok();
                if tokio::time::timeout(Duration::from_millis(200), rx)
                    .await
                    .map(|resp| resp.is_ok())
                    .unwrap_or_default()
                {
                    break;
                }
            }
        })
        .await
        .std_context("timeout")?;
        // Let the pongs for the pings sent on connect arrive, so no ping is
        // outstanding: the connection is healthy and merely idle.
        tokio::time::sleep(Duration::from_millis(200)).await;

        proxy.freeze();
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME).await;
        tokio::time::resume();

        assert!(
            tokio::time::timeout(Duration::from_secs(10), &mut task)
                .await
                .is_ok(),
            "actor task is stuck closing its connection to an unresponsive relay"
        );
        cancel_token.cancel();
        Ok(())
    }

    /// The production failure: one relay connection stuck closing (above) stops the
    /// [`RelayActor`] from reaching any other relay, so a working relay is never used
    /// again and the actor's own inbox fills up ("channel is full").
    #[tokio::test]
    #[traced_test]
    async fn relay_actor_reaches_other_relays_while_one_never_answers_close() -> Result {
        let (_relay_map, relay_url, server) = test_utils::run_relay_server().await?;
        let proxy = FreezableProxy::start(server.https_addr().unwrap()).await;

        let (recv_tx, mut recv_rx) = mpsc::channel(16);
        let metrics = Arc::new(SocketMetrics::default());
        let config = Config {
            my_relay: Default::default(),
            secret_key: SecretKey::from_bytes(&[1u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: metrics.clone(),
            relay_map: RelayMap::empty(),
            min_protocol_version: crate::RelayProtocolVersion::OLDEST,
        };
        let cancel_token = CancellationToken::new();
        let actor = RelayActor::new(config, recv_tx, cancel_token.clone());
        let (actor_tx, actor_rx) = mpsc::channel(256);
        let (send_tx, send_rx) = mpsc::channel(256);
        let send_rx = RelaySendReceiver {
            receiver: send_rx,
            space: Default::default(),
        };
        let _actor_task = AbortOnDropHandle::new(tokio::spawn(
            actor
                .run(actor_rx, send_rx)
                .instrument(info_span!("relay-actor")),
        ));

        // Open a relay connection through the proxy, then let it go idle and
        // close while the relay behind the proxy has gone silent.
        send_tx
            .send(RelaySendItem {
                remote_endpoint: SecretKey::from_bytes(&[9u8; 32]).public(),
                url: proxy.url.clone(),
                datagrams: Datagrams::from(b"hello"),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while metrics.relay_conns_success.get() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .std_context("proxied relay never connected")?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        proxy.freeze();
        tokio::time::pause();
        tokio::time::advance(RELAY_INACTIVE_CLEANUP_TIME).await;
        tokio::time::resume();
        // Let the idle connection reach its close.
        tokio::time::sleep(Duration::from_millis(500)).await;

        // A datagram for a peer on the working relay. Started only now, as
        // advancing time would also have expired this peer's idle connection.
        let (peer, _echo_task) = start_echo_endpoint(relay_url.clone());
        send_recv_echo_within(
            Duration::from_secs(20),
            RelaySendItem {
                remote_endpoint: peer,
                url: relay_url.clone(),
                datagrams: Datagrams::from(b"still reachable"),
            },
            &send_tx,
            &mut recv_rx,
        )
        .await
        .std_context("relay actor never reached the working relay")?;

        // The actor still drains its control inbox.
        for _ in 0..300 {
            tokio::time::timeout(Duration::from_secs(5), actor_tx.send(check_connection()))
                .await
                .std_context("relay actor stopped reading its inbox")?
                .unwrap();
        }
        cancel_token.cancel();
        Ok(())
    }

    /// Like [`send_recv_echo`], with a caller-chosen overall deadline that fails the
    /// test with an error instead of a panic. Skips late echoes of other items.
    async fn send_recv_echo_within(
        deadline: Duration,
        item: RelaySendItem,
        tx: &mpsc::Sender<RelaySendItem>,
        rx: &mut mpsc::Receiver<RelayRecvDatagram>,
    ) -> Result<()> {
        tokio::time::timeout(deadline, async move {
            loop {
                let res = tokio::time::timeout(UNDELIVERABLE_DATAGRAM_TIMEOUT, async {
                    tx.send(item.clone()).await.std_context("send item")?;
                    loop {
                        let RelayRecvDatagram { datagrams, .. } =
                            rx.recv().await.std_context("receive queue closed")?;
                        if datagrams == item.datagrams {
                            return Ok::<_, Error>(());
                        }
                    }
                })
                .await;
                if matches!(res, Ok(Ok(()))) {
                    break;
                }
            }
        })
        .await
        .std_context("echo deadline exceeded")
    }

    /// Creates a [`RelayActor`] that is not running yet.
    fn new_relay_actor() -> (RelayActor, mpsc::Receiver<RelayRecvDatagram>) {
        let (recv_tx, recv_rx) = mpsc::channel(16);
        let config = Config {
            my_relay: Default::default(),
            secret_key: SecretKey::from_bytes(&[1u8; 32]),
            dns_resolver: DnsResolver::new(),
            proxy_url: None,
            min_protocol_version: crate::RelayProtocolVersion::OLDEST,
            ipv6_reported: Arc::new(AtomicBool::new(false)),
            tls_config: CaTlsConfig::insecure_skip_verify()
                .client_config(default_provider())
                .expect("infallible"),
            metrics: Default::default(),
            relay_map: RelayMap::empty(),
        };
        let actor = RelayActor::new(config, recv_tx, CancellationToken::new());
        (actor, recv_rx)
    }

    /// Runs `actor`, returning its inbox, its datagram queue and its task.
    fn spawn_relay_actor(
        actor: RelayActor,
    ) -> (
        mpsc::Sender<RelayActorMessage>,
        mpsc::Sender<RelaySendItem>,
        AbortOnDropHandle<()>,
    ) {
        let (msg_tx, msg_rx) = mpsc::channel(256);
        let (send_tx, receiver) = mpsc::channel(256);
        let send_rx = RelaySendReceiver {
            receiver,
            space: Default::default(),
        };
        let task = tokio::spawn(
            actor
                .run(msg_rx, send_rx)
                .instrument(info_span!("relay-actor")),
        );
        (msg_tx, send_tx, AbortOnDropHandle::new(task))
    }

    /// Waits until the relay server answers a ping sent through `handle`.
    async fn wait_connected(handle: &ActiveRelayHandle) -> Result {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                let msg = ActiveRelayMessage::PingServer(tx);
                handle.inbox_addr.try_send(msg).ok();
                if let Ok(Ok(())) = tokio::time::timeout(Duration::from_millis(200), rx).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .std_context("relay connection does not work")
    }

    /// The message for a network change that leaves only the loopback addresses.
    fn check_connection() -> RelayActorMessage {
        let local_ips = loopback_ips();
        RelayActorMessage::CheckConnectionAfterNetworkChange { local_ips }
    }

    fn loopback_ips() -> Vec<IpAddr> {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    }

    /// Sends `item` once and waits up to 2s for its echo.
    ///
    /// There is no retry, so anything that holds up the relay fails the test.
    async fn echo_once(
        item: &RelaySendItem,
        tx: &mpsc::Sender<RelaySendItem>,
        rx: &mut mpsc::Receiver<RelayRecvDatagram>,
    ) -> Result {
        tokio::time::timeout(Duration::from_secs(2), async {
            tx.send(item.clone()).await.std_context("send item")?;
            while rx
                .recv()
                .await
                .std_context("receive queue closed")?
                .datagrams
                != item.datagrams
            {}
            Ok::<_, Error>(())
        })
        .await
        .std_context("echo was held up")?
    }

    /// What the [`RelayActor`] does while the connection to one relay hangs.
    #[derive(Debug, PartialEq)]
    enum WhileHung {
        PeriodicCheck,
        ConnectionCheck,
        HomeRelayChange,
        RouteLookup,
    }

    /// Hangs the connection to the home relay and checks that another relay is not held up at
    /// any time until the hung connection is replaced.
    async fn other_relay_is_not_held_up(event: WhileHung) -> Result {
        let (_map_a, home_url, _server_a) = test_utils::run_relay_server().await?;
        let (_map_b, other_url, _server_b) = test_utils::run_relay_server().await?;
        let (home_peer, _home_echo) = start_echo_endpoint(home_url.clone());
        // Another peer: one that is known on the home relay would be reached through it.
        let (other_peer, _other_echo) =
            start_echo_endpoint_with_key(SecretKey::from_bytes(&[9u8; 32]), other_url.clone());
        let via_home = RelaySendItem {
            remote_endpoint: home_peer,
            url: home_url.clone(),
            datagrams: Datagrams::from(b"via home"),
        };
        let via_other = RelaySendItem {
            remote_endpoint: other_peer,
            url: other_url.clone(),
            datagrams: Datagrams::from(b"via other"),
        };

        let (mut actor, mut recv_rx) = new_relay_actor();
        let my_relay = actor.config.my_relay.clone();
        let metrics = actor.config.metrics.clone();
        let home_report = Report {
            preferred_relay: Some(home_url.clone()),
            ..Default::default()
        };
        actor.on_network_change(home_report);
        let home = actor.active_relay_handle(home_url);
        let (msg_tx, send_tx, _task) = spawn_relay_actor(actor);
        send_recv_echo(via_home.clone(), &send_tx, &mut recv_rx).await?;
        send_recv_echo(via_other.clone(), &send_tx, &mut recv_rx).await?;

        home.inbox_addr.send(ActiveRelayMessage::Hang).await.ok();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let filler = || ActiveRelayMessage::SetHomeRelay(true);
        while home.inbox_addr.try_send(filler()).is_ok() {}

        match event {
            WhileHung::PeriodicCheck => {}
            WhileHung::ConnectionCheck => {
                msg_tx.send(check_connection()).await.ok();
            }
            WhileHung::HomeRelayChange => {
                let report = Report {
                    preferred_relay: Some(other_url),
                    ..Default::default()
                };
                let msg = RelayActorMessage::NetworkChange { report };
                msg_tx.send(msg).await.ok();
            }
            WhileHung::RouteLookup => {
                let unknown = RelaySendItem {
                    remote_endpoint: SecretKey::from_bytes(&[2u8; 32]).public(),
                    url: "https://relay.invalid".parse().unwrap(),
                    datagrams: Datagrams::from(b"lost"),
                };
                send_tx.send(unknown).await.ok();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        echo_once(&via_other, &send_tx, &mut recv_rx).await?;

        tokio::time::pause();
        tokio::time::advance(ACTOR_CHECK_INTERVAL).await;
        tokio::time::resume();
        tokio::time::timeout(ACTOR_CHECK_TIMEOUT * 2, async {
            while !home.inbox_addr.is_closed() {
                echo_once(&via_other, &send_tx, &mut recv_rx).await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<_, Error>(())
        })
        .await
        .std_context("hung connection was not replaced")??;

        let deadline = Duration::from_secs(20);
        send_recv_echo_within(deadline, via_home, &send_tx, &mut recv_rx)
            .await
            .std_context("hung relay does not work again")?;
        send_recv_echo_within(deadline, via_other, &send_tx, &mut recv_rx).await?;
        assert!(my_relay.get().is_some_and(|status| status.is_connected()));
        assert_eq!(metrics.relay_actors_replaced.get(), 1);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn periodic_check_of_hung_relay_does_not_hold_up_others() -> Result {
        other_relay_is_not_held_up(WhileHung::PeriodicCheck).await
    }

    #[tokio::test]
    #[traced_test]
    async fn connection_check_of_hung_relay_does_not_hold_up_others() -> Result {
        other_relay_is_not_held_up(WhileHung::ConnectionCheck).await
    }

    #[tokio::test]
    #[traced_test]
    async fn home_relay_change_with_hung_relay_does_not_hold_up_others() -> Result {
        other_relay_is_not_held_up(WhileHung::HomeRelayChange).await
    }

    #[tokio::test]
    #[traced_test]
    async fn route_lookup_with_hung_relay_does_not_hold_up_others() -> Result {
        other_relay_is_not_held_up(WhileHung::RouteLookup).await
    }

    /// One network change causes a rebind and a connection check. Neither holds up the relays:
    /// they use the addresses that come with them instead of reading the interfaces.
    #[tokio::test]
    #[traced_test]
    async fn network_change_does_not_hold_up_relays() -> Result {
        let (_map, url, _server) = test_utils::run_relay_server().await?;
        let (peer, _echo) = start_echo_endpoint(url.clone());
        let (actor, mut recv_rx) = new_relay_actor();
        let metrics = actor.config.metrics.clone();
        let (msg_tx, send_tx, _task) = spawn_relay_actor(actor);
        let item = RelaySendItem {
            remote_endpoint: peer,
            url,
            datagrams: Datagrams::from(b"hello"),
        };
        send_recv_echo(item.clone(), &send_tx, &mut recv_rx).await?;

        let local_ips = loopback_ips();
        let rebind = RelayActorMessage::MaybeCloseRelaysOnRebind { local_ips };
        msg_tx.send(rebind).await.ok();
        msg_tx.send(check_connection()).await.ok();
        tokio::time::sleep(Duration::from_millis(100)).await;
        echo_once(&item, &send_tx, &mut recv_rx).await?;
        assert_eq!(metrics.relay_conns_success.get(), 1);

        // The address of the connection is gone, so it reconnects.
        let local_ips = Vec::new();
        let rebind = RelayActorMessage::MaybeCloseRelaysOnRebind { local_ips };
        msg_tx.send(rebind).await.ok();
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_recv_echo(item, &send_tx, &mut recv_rx).await?;
        assert_eq!(metrics.relay_conns_success.get(), 2);
        Ok(())
    }

    /// The log of a dropped message names its kind but not the local IP addresses in it.
    #[tokio::test]
    #[traced_test]
    async fn dropped_message_is_logged_without_addresses() {
        let (mut actor, _recv_rx) = new_relay_actor();
        let handle = actor.active_relay_handle("https://relay.invalid".parse().unwrap());
        // The actor does not run before the first await.
        while handle
            .inbox_addr
            .try_send(ActiveRelayMessage::SetHomeRelay(false))
            .is_ok()
        {}
        let local_ips = vec![Ipv4Addr::new(192, 0, 2, 77).into()];
        handle.try_send(ActiveRelayMessage::CheckConnection { local_ips });
        assert!(logs_contain("inbox full"));
        assert!(logs_contain("CheckConnection"));
        assert!(!logs_contain("192.0.2.77"));
    }

    /// Aborting a task that blocks its thread takes effect only once it unblocks, and until
    /// then it runs on: here it reports its connection as lost after the new one works.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[traced_test]
    async fn replaced_actor_does_not_change_home_relay_status() -> Result {
        let (_map, url, _server) = test_utils::run_relay_server().await?;
        let (mut actor, _recv_rx) = new_relay_actor();
        let my_relay = actor.config.my_relay.clone();
        let report = Report {
            preferred_relay: Some(url.clone()),
            ..Default::default()
        };
        actor.on_network_change(report);
        let old = actor.active_relay_handle(url.clone());
        wait_connected(&old).await?;
        let (unblock, until) = std::sync::mpsc::channel();
        let block = ActiveRelayMessage::BlockThread(std::sync::Mutex::new(until));
        old.inbox_addr.send(block).await.ok();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let metrics = actor.config.metrics.clone();
        assert_eq!(metrics.relay_actors_replaced.get(), 0);
        actor.replace_active_relay(url.clone(), old.clone());
        assert_eq!(metrics.relay_actors_replaced.get(), 1);
        // A second check that failed for the same actor replaces nothing.
        actor.replace_active_relay(url.clone(), old.clone());
        assert_eq!(metrics.relay_actors_replaced.get(), 1);
        wait_connected(&actor.active_relay_handle(url)).await?;
        assert!(my_relay.get().is_some_and(|status| status.is_connected()));
        assert!(!old.inbox_addr.is_closed(), "old task ended too early");

        drop(unblock);
        tokio::time::timeout(Duration::from_secs(5), old.inbox_addr.closed())
            .await
            .std_context("old task still runs")?;
        let status = my_relay.get();
        assert!(
            status.as_ref().is_some_and(|status| status.is_connected()),
            "{status:?}"
        );
        Ok(())
    }
}
