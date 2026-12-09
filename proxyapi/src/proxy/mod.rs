mod dns;
pub(crate) mod forward;
mod http1;
mod http2;
#[cfg(feature = "http3")]
mod http3;
mod outbound;
mod raw;
pub(crate) mod reverse;
mod socks;
mod tls;
mod udp;
mod wireguard;

use std::{error::Error as StdError, future::Future, net::SocketAddr, path::PathBuf, sync::Arc};

use http::Uri;
use proxyapi_models::ProxiedRequest;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::ca::Ssl;
use crate::error::Error;
use crate::event::ProxyEvent;
use crate::handler::CapturingHandler;
use crate::intercept::InterceptConfig;
#[cfg(feature = "scripting")]
use crate::scripting::ScriptEngine;
#[cfg(unix)]
use crate::UnixClient;
use crate::{ClientInfo, HttpContext, HttpHandler};

pub use dns::{DnsConfig, DnsDecision, DnsHandler};
pub use outbound::UpstreamProxyConfig;
pub use tls::UpstreamTlsConfig;
pub use wireguard::WireGuardConfig;

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// Check if an error is a benign "shutting down" or "connection closed" error.
///
/// Protocol engines can report these when the peer closes during shutdown.
pub(crate) fn is_benign_shutdown_error(e: &dyn std::error::Error) -> bool {
    let msg = e.to_string();
    msg.contains("shutting down") || msg.contains("connection was not closed cleanly")
}

/// Normalize a transport-neutral request for the native HTTP/1 client. The
/// client adds the destination Host field only at serialization time.
pub(crate) fn prepare_upstream_protocol_request(
    req: &mut crate::ProxyRequest,
    preserve_upgrade: bool,
) -> Result<(), proxelar_proto::ProtocolError> {
    if !preserve_upgrade {
        let connection_tokens = req
            .head
            .headers
            .get_all("connection")
            .flat_map(|value| value.split(|byte| *byte == b','))
            .map(trim_header_ows)
            .filter(|token| !token.is_empty())
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        req.head.headers.remove("connection");
        for token in connection_tokens {
            req.head.headers.remove(token);
        }
        for name in [
            b"keep-alive".as_slice(),
            b"proxy-connection".as_slice(),
            b"transfer-encoding".as_slice(),
            b"upgrade".as_slice(),
        ] {
            req.head.headers.remove(name);
        }
    }
    req.head.headers.remove("host");
    req.head.headers.remove("proxy-authorization");
    req.head.headers.remove("te");

    let cookies = req
        .head
        .headers
        .get_all("cookie")
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>();
    if !cookies.is_empty() {
        let joined = bstr::join(b"; ", cookies);
        req.head.headers.set("cookie", joined).map_err(|error| {
            proxelar_proto::ProtocolError::new(
                proxelar_proto::ErrorKind::MalformedMessage,
                error.to_string(),
            )
        })?;
    }
    req.head.version = http::Version::HTTP_11;
    Ok(())
}

fn trim_header_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

/// Configuration for creating a [`Proxy`].
pub struct ProxyConfig {
    /// Address to listen on.
    ///
    /// Ignored by [`Proxy::serve`] and [`Proxy::serve_with_handler`], which
    /// serve a listener bound by the caller.
    pub addr: SocketAddr,
    /// Listener and capture mode.
    pub mode: ProxyMode,
    /// Channel for emitting captured proxy events.
    pub event_tx: mpsc::Sender<ProxyEvent>,
    /// Directory for CA certificate and key files.
    pub ca_dir: PathBuf,
    /// Upstream HTTPS server trust policy.
    pub upstream_tls: UpstreamTlsConfig,
    /// Optional intercept controller for interactive request/response editing.
    pub intercept: Option<Arc<InterceptConfig>>,
    /// Maximum body bytes buffered for capture/editing before streaming passthrough.
    ///
    /// `None` means unlimited capture.
    pub body_capture_limit: Option<usize>,
    /// Optional path to a Lua script for request/response hooks.
    #[cfg(feature = "scripting")]
    pub script_path: Option<PathBuf>,
    /// Optional channel for receiving replay requests from the UI.
    pub replay_rx: Option<mpsc::Receiver<ProxiedRequest>>,
}

/// Listener and capture topology used by the proxy.
#[derive(Debug, Clone)]
pub enum ProxyMode {
    /// Forward proxy: clients send CONNECT requests, proxy tunnels and intercepts.
    Forward,
    /// Reverse proxy: all requests are rewritten to the given target URI.
    Reverse {
        /// Target upstream (must include scheme and authority, e.g. `http://localhost:3000`).
        target: Uri,
    },
    /// SOCKS5 listener with HTTP/HTTPS inspection and raw TCP fallback.
    Socks5,
    /// UDP and TCP DNS inspection/override mode.
    Dns { config: DnsConfig },
    /// Raw UDP request/response inspection through a fixed target.
    Udp { target: SocketAddr },
    /// Privilege-free WireGuard endpoint with userspace TCP/UDP reconstruction.
    WireGuard { config: WireGuardConfig },
}

/// A listener bound by the caller, served by [`Proxy::serve`] or
/// [`Proxy::serve_with_handler`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Listener {
    /// Accept clients over TCP.
    Tcp(TcpListener),
    /// Accept clients over a Unix socket, identified by the credentials of
    /// their process ([`ClientInfo::Unix`]). A client whose credentials
    /// cannot be read is disconnected.
    ///
    /// The proxy never removes the socket file: whoever bound it does.
    #[cfg(unix)]
    Unix(UnixListener),
}

impl From<TcpListener> for Listener {
    fn from(listener: TcpListener) -> Self {
        Self::Tcp(listener)
    }
}

#[cfg(unix)]
impl From<UnixListener> for Listener {
    fn from(listener: UnixListener) -> Self {
        Self::Unix(listener)
    }
}

impl Listener {
    const fn is_tcp(&self) -> bool {
        match self {
            Self::Tcp(_) => true,
            #[cfg(unix)]
            Self::Unix(_) => false,
        }
    }

    async fn accept(&self) -> std::io::Result<(ClientStream, ClientInfo)> {
        match self {
            Self::Tcp(listener) => {
                let (stream, address) = listener.accept().await?;
                disable_nagle(&stream);
                limit_unsent_bytes(&stream);
                Ok((ClientStream::Tcp(stream), ClientInfo::Ip(address)))
            }
            #[cfg(unix)]
            Self::Unix(listener) => {
                let (stream, _) = listener.accept().await?;
                let cred = stream.peer_cred()?;
                let client = UnixClient::new(cred.uid(), cred.gid(), cred.pid());
                Ok((ClientStream::Unix(stream), ClientInfo::Unix(client)))
            }
        }
    }
}

/// A client connection accepted from a [`Listener`].
enum ClientStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

/// The proxy server.
pub struct Proxy {
    config: ProxyConfig,
    body_capture_directory: Option<PathBuf>,
    capture_completion: Option<crate::body::CaptureCompletion>,
    route_rules: Option<Arc<crate::rules::RouteRules>>,
    upstream_proxy: Option<UpstreamProxyConfig>,
}

impl Proxy {
    /// Create a new proxy with the given configuration.
    pub const fn new(config: ProxyConfig) -> Self {
        Self {
            config,
            body_capture_directory: None,
            capture_completion: None,
            route_rules: None,
            upstream_proxy: None,
        }
    }

    /// Capture response bodies in anonymous files created in this directory.
    ///
    /// The built-in handler streams captures to disk with bounded buffers. Its
    /// completion events contain empty response previews and complete file
    /// handles; [`ProxyConfig::body_capture_limit`] bounds each captured file.
    #[must_use]
    pub fn with_body_capture_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.body_capture_directory = directory;
        self
    }

    /// Finish disk captures whose client disconnected before the end of the
    /// response.
    ///
    /// Off (`None`) by default: a client that stops reading ends the origin
    /// transfer and its partial capture is discarded. See
    /// [`CaptureCompletion`](crate::body::CaptureCompletion). Has no effect
    /// without [`Proxy::with_body_capture_directory`].
    #[must_use]
    pub fn with_capture_completion(
        mut self,
        completion: Option<crate::body::CaptureCompletion>,
    ) -> Self {
        self.capture_completion = completion;
        self
    }

    /// Attach declarative map-local, map-remote, redirect, mock, and header rules.
    #[must_use]
    pub fn with_route_rules(mut self, rules: Arc<crate::rules::RouteRules>) -> Self {
        self.route_rules = Some(rules);
        self
    }

    /// Chain all upstream requests through an HTTP CONNECT or SOCKS5 proxy.
    #[must_use]
    pub fn with_upstream_proxy(mut self, proxy: UpstreamProxyConfig) -> Self {
        self.upstream_proxy = Some(proxy);
        self
    }

    /// Start the proxy and run until the `shutdown` future resolves.
    pub async fn start(self, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
        if let ProxyMode::Dns { config } = &self.config.mode {
            return dns::serve(
                self.config.addr,
                config.clone(),
                dns::ForwardAll,
                self.config.event_tx.clone(),
                shutdown,
            )
            .await
            .map_err(Error::Io);
        }
        if let ProxyMode::Udp { target } = &self.config.mode {
            return udp::serve(
                self.config.addr,
                *target,
                self.config.event_tx.clone(),
                shutdown,
            )
            .await
            .map_err(Error::Io);
        }
        self.run(None, shutdown).await
    }

    /// Like [`Proxy::start`], but serve clients from a `listener` the caller
    /// has already bound. [`ProxyConfig::addr`] is ignored.
    ///
    /// Binding first lets the caller handle bind errors, such as a port
    /// already in use, before the proxy runs, and pick an ephemeral port and
    /// read it back. Connections made in between wait in the listener's
    /// backlog.
    ///
    /// [`ProxyMode::Forward`] serves a TCP or Unix listener.
    /// [`ProxyMode::Reverse`] and [`ProxyMode::Socks5`] serve a TCP listener
    /// only. A reverse proxy to an `https` target with the `http3` feature
    /// also binds the UDP port matching the listener's address. Modes that do
    /// not accept TCP clients (`reverse:http3`, DNS, UDP, WireGuard) are
    /// rejected: use [`Proxy::start`].
    pub async fn serve(
        self,
        listener: impl Into<Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        let listener = listener.into();
        let tcp_listener = listener.is_tcp();
        match &self.config.mode {
            ProxyMode::Forward => {}
            ProxyMode::Reverse { target } => {
                if !reverse_listener_plan(target.scheme_str().unwrap_or_default())?.tcp {
                    return Err(Error::Other(
                        "reverse:http3 does not accept TCP clients. Use Proxy::start".to_owned(),
                    ));
                }
                if !tcp_listener {
                    return Err(Error::Other(
                        "reverse mode only serves TCP listeners".to_owned(),
                    ));
                }
            }
            ProxyMode::Socks5 => {
                if !tcp_listener {
                    return Err(Error::Other(
                        "SOCKS5 mode only serves TCP listeners".to_owned(),
                    ));
                }
            }
            ProxyMode::Dns { .. } | ProxyMode::Udp { .. } | ProxyMode::WireGuard { .. } => {
                return Err(Error::Other(
                    "DNS, UDP and WireGuard modes bind their own sockets. Use Proxy::start"
                        .to_owned(),
                ));
            }
        }
        self.run(Some(listener), shutdown).await
    }

    /// Serve the built-in capturing handler on `bound`, or on a TCP listener
    /// bound to [`ProxyConfig::addr`] when the mode needs one.
    async fn run(
        self,
        bound: Option<Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        // Load Lua script engine if a script path was provided.
        #[cfg(feature = "scripting")]
        let script_engine: Option<Arc<ScriptEngine>> = self
            .config
            .script_path
            .as_ref()
            .map(|p| {
                tracing::info!("Loading Lua script: {}", p.display());
                ScriptEngine::new(p).map(Arc::new)
            })
            .transpose()?;

        let ca_dir = self.config.ca_dir.clone();
        let ca =
            Arc::new(tokio::task::spawn_blocking(move || Ssl::load_or_generate(&ca_dir)).await??);

        if self.config.upstream_tls.is_insecure() {
            tracing::warn!(
                "Upstream TLS certificate verification is disabled; traffic is vulnerable to upstream MITM"
            );
        }

        let tls_config = Arc::new(tls::build_client_config(&self.config.upstream_tls)?);
        let outbound = outbound::OutboundConnector::new(self.upstream_proxy.as_ref());
        let native_route = self
            .upstream_proxy
            .as_ref()
            .map(|proxy| proxy.destination().to_string());
        let native_pool = Arc::new(http1::new_pool(outbound.clone(), Arc::clone(&tls_config)));
        let mut replay_rx = self.config.replay_rx;

        if let ProxyMode::WireGuard { config } = &self.config.mode {
            let mut handler = CapturingHandler::new(self.config.event_tx.clone())
                .with_body_capture_limit(self.config.body_capture_limit)
                .with_body_capture_directory(self.body_capture_directory.clone())
                .with_capture_completion(self.capture_completion.clone());
            if let Some(ref intercept) = self.config.intercept {
                handler = handler.with_intercept(Arc::clone(intercept));
            }
            if let Some(ref rules) = self.route_rules {
                handler = handler.with_route_rules(Arc::clone(rules));
            }
            #[cfg(feature = "scripting")]
            if let Some(ref engine) = script_engine {
                handler = handler.with_script_engine(Arc::clone(engine));
            }
            return wireguard::serve(
                self.config.addr,
                config.clone(),
                handler,
                ca,
                native_pool,
                native_route,
                self.config.upstream_tls.clone(),
                self.config.event_tx.clone(),
                replay_rx,
                shutdown,
            )
            .await
            .map_err(Error::Io);
        }

        let reverse_scheme = match &self.config.mode {
            ProxyMode::Reverse { target } => target.scheme_str(),
            _ => None,
        };
        let listener_plan = match reverse_scheme {
            Some(scheme) => reverse_listener_plan(scheme)?,
            None => ReverseListenerPlan::tcp_only(),
        };
        #[cfg(feature = "http3")]
        if listener_plan.http3 && self.upstream_proxy.is_some() {
            return Err(Error::Other(
                "reverse HTTP/3 cannot use a TCP-only upstream proxy".to_owned(),
            ));
        }

        let listener = match bound {
            Some(listener) => Some(listener),
            None if listener_plan.tcp => Some(Listener::Tcp(bind_tcp(self.config.addr)?)),
            None => None,
        };
        // A Unix listener has no socket address: only forward mode serves
        // one, and it then skips the checks that compare against it.
        let tcp_addr = match listener.as_ref() {
            Some(Listener::Tcp(listener)) => {
                let address = listener.local_addr()?;
                tracing::info!("Proxy listening on {address}");
                Some(address)
            }
            #[cfg(unix)]
            Some(Listener::Unix(listener)) => {
                tracing::info!("Proxy listening on {:?}", listener.local_addr()?);
                None
            }
            None => None,
        };
        let listen_addr = tcp_addr.unwrap_or(self.config.addr);

        #[cfg(feature = "http3")]
        let mut h3_server = if listener_plan.http3 {
            let ProxyMode::Reverse { target } = &self.config.mode else {
                unreachable!("HTTP/3 listener is reverse-only")
            };
            let mut handler = CapturingHandler::new(self.config.event_tx.clone())
                .with_body_capture_limit(self.config.body_capture_limit)
                .with_body_capture_directory(self.body_capture_directory.clone())
                .with_capture_completion(self.capture_completion.clone());
            if let Some(ref intercept) = self.config.intercept {
                handler = handler.with_intercept(Arc::clone(intercept));
            }
            if let Some(ref rules) = self.route_rules {
                handler = handler.with_route_rules(Arc::clone(rules));
            }
            #[cfg(feature = "scripting")]
            if let Some(ref engine) = script_engine {
                handler = handler.with_script_engine(Arc::clone(engine));
            }
            let address = if listener_plan.tcp {
                listen_addr
            } else {
                self.config.addr
            };
            let server = reverse::ReverseH3Server::bind(
                address,
                target.clone(),
                handler,
                Arc::clone(&ca),
                &self.config.upstream_tls,
            )
            .await?;
            Some(Box::pin(server.serve()) as H3ServerFuture)
        } else {
            None
        };
        #[cfg(not(feature = "http3"))]
        let mut h3_server: Option<()> = None;

        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                result = accept_client(listener.as_ref()) => {
                    let (stream, client) = match result {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::warn!("Failed to accept connection: {e}");
                            continue;
                        }
                    };
                    let context = HttpContext::new(client);
                    let mut handler = CapturingHandler::new(self.config.event_tx.clone())
                        .with_body_capture_limit(self.config.body_capture_limit)
                        .with_body_capture_directory(self.body_capture_directory.clone())
                        .with_capture_completion(self.capture_completion.clone());
                    if let Some(ref ic) = self.config.intercept {
                        handler = handler.with_intercept(Arc::clone(ic));
                    }
                    if let Some(ref rules) = self.route_rules {
                        handler = handler.with_route_rules(Arc::clone(rules));
                    }
                    #[cfg(feature = "scripting")]
                    if let Some(ref engine) = script_engine {
                        handler = handler.with_script_engine(Arc::clone(engine));
                    }
                    let ca = Arc::clone(&ca);
                    let outbound = outbound.clone();
                    let upstream_tls = Arc::clone(&tls_config);
                    let native_pool = Arc::clone(&native_pool);
                    let native_route = native_route.clone();

                    #[cfg(not(unix))]
                    let ClientStream::Tcp(stream) = stream;
                    #[cfg(unix)]
                    let stream = match stream {
                        ClientStream::Tcp(stream) => stream,
                        ClientStream::Unix(stream) => {
                            // `serve` only accepts a Unix listener in forward mode.
                            tokio::spawn(forward::handle_connection(
                                stream,
                                context,
                                handler,
                                ca,
                                native_pool,
                                native_route,
                                tcp_addr,
                            ));
                            continue;
                        }
                    };
                    match &self.config.mode {
                        ProxyMode::Forward => {
                            tokio::spawn(forward::handle_connection(
                                stream,
                                context,
                                handler,
                                ca,
                                native_pool,
                                native_route,
                                tcp_addr,
                            ));
                        }
                        ProxyMode::Reverse { target } => {
                            let config = reverse::ReverseConnectionConfig::new(
                                target.clone(),
                                ca,
                                native_pool,
                                native_route,
                                outbound,
                                upstream_tls,
                            );
                            tokio::spawn(reverse::handle_connection(
                                stream,
                                context,
                                handler,
                                config,
                            ));
                        }
                        ProxyMode::Socks5 => {
                            tokio::spawn(socks::handle_connection(
                                stream,
                                context,
                                handler,
                                ca,
                                outbound,
                                upstream_tls,
                                listen_addr,
                            ));
                        }
                        ProxyMode::Dns { .. } => unreachable!("DNS mode uses its own serve loop"),
                        ProxyMode::Udp { .. } => unreachable!("UDP mode uses its datagram loop"),
                        ProxyMode::WireGuard { .. } => {
                            unreachable!("WireGuard mode uses its UDP serve loop")
                        }
                    }
                }
                result = poll_h3_server(&mut h3_server) => {
                    return result;
                }
                Some(req) = recv_replay(&mut replay_rx) => {
                    let mut handler = CapturingHandler::new(self.config.event_tx.clone())
                        .with_body_capture_limit(self.config.body_capture_limit)
                        .with_body_capture_directory(self.body_capture_directory.clone())
                        .with_capture_completion(self.capture_completion.clone());
                    if let Some(ref ic) = self.config.intercept {
                        handler = handler.with_intercept(Arc::clone(ic));
                    }
                    if let Some(ref rules) = self.route_rules {
                        handler = handler.with_route_rules(Arc::clone(rules));
                    }
                    #[cfg(feature = "scripting")]
                    if let Some(ref engine) = script_engine {
                        handler = handler.with_script_engine(Arc::clone(engine));
                    }
                    tokio::spawn(forward::handle_replay(
                        req,
                        handler,
                        Arc::clone(&native_pool),
                        native_route.clone(),
                    ));
                }
                () = &mut shutdown => {
                    tracing::info!("Proxy shutting down");
                    break;
                }
            }
        }

        Ok(())
    }

    /// Start the proxy with a custom [`HttpHandler`] and run until the
    /// `shutdown` future resolves.
    ///
    /// The handler is cloned for every accepted connection.
    ///
    /// Only [`ProxyMode::Forward`] is supported. Route rules attached with
    /// [`Proxy::with_route_rules`] are rejected, apply policy inside
    /// `handle_request` instead.
    /// `ProxyConfig` settings specific to [`CapturingHandler`] (`intercept`,
    /// `body_capture_limit`, `replay_rx`, and `script_path` when scripting is
    /// enabled) are also rejected. The supplied handler controls its own
    /// capture and event emission.
    ///
    /// Binds [`ProxyConfig::addr`] and serves it like
    /// [`Proxy::serve_with_handler`].
    pub async fn start_with_handler<H: HttpHandler>(
        self,
        handler: H,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        let listener = bind_tcp(self.config.addr)?;
        self.serve_with_handler(listener, handler, shutdown).await
    }

    /// Like [`Proxy::start_with_handler`], but serve clients from a
    /// `listener` the caller has already bound. [`ProxyConfig::addr`] is
    /// ignored.
    ///
    /// Binding first lets the caller pick an ephemeral port and read it
    /// back, and handle bind errors before starting the proxy. Connections
    /// made in between wait in the listener's backlog.
    pub async fn serve_with_handler<H: HttpHandler>(
        self,
        listener: impl Into<Listener>,
        handler: H,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        if !matches!(self.config.mode, ProxyMode::Forward) {
            return Err(Error::Other(
                "custom handlers are only supported in forward mode".to_owned(),
            ));
        }
        if self.route_rules.is_some() {
            return Err(Error::Other(
                "custom handlers do not apply route rules. Handle them in the handler".to_owned(),
            ));
        }
        for (configured, field) in [
            (self.config.intercept.is_some(), "intercept"),
            (
                self.config.body_capture_limit.is_some(),
                "body_capture_limit",
            ),
            (self.config.replay_rx.is_some(), "replay_rx"),
        ] {
            if configured {
                return Err(Error::Other(format!(
                    "custom handlers do not support ProxyConfig::{field}"
                )));
            }
        }
        #[cfg(feature = "scripting")]
        if self.config.script_path.is_some() {
            return Err(Error::Other(
                "custom handlers do not support ProxyConfig::script_path".to_owned(),
            ));
        }

        let ca_dir = self.config.ca_dir.clone();
        let ca =
            Arc::new(tokio::task::spawn_blocking(move || Ssl::load_or_generate(&ca_dir)).await??);

        if self.config.upstream_tls.is_insecure() {
            tracing::warn!(
                "Upstream TLS certificate verification is disabled. Traffic is vulnerable to upstream MITM"
            );
        }

        let tls_config = Arc::new(tls::build_client_config(&self.config.upstream_tls)?);
        let outbound = outbound::OutboundConnector::new(self.upstream_proxy.as_ref());
        let native_route = self
            .upstream_proxy
            .as_ref()
            .map(|proxy| proxy.destination().to_string());
        let native_pool = Arc::new(http1::new_pool(outbound, Arc::clone(&tls_config)));
        let listener = listener.into();
        let listen_addr = match &listener {
            Listener::Tcp(listener) => {
                let address = listener.local_addr()?;
                tracing::info!("Proxy listening on {address}");
                Some(address)
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                tracing::info!("Proxy listening on {:?}", listener.local_addr()?);
                None
            }
        };
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                result = listener.accept() => {
                    let (stream, client) = match result {
                        Ok(conn) => conn,
                        Err(e) => {
                            tracing::warn!("Failed to accept connection: {e}");
                            continue;
                        }
                    };
                    let context = HttpContext::new(client);
                    let handler = handler.clone();
                    let ca = Arc::clone(&ca);
                    let native_pool = Arc::clone(&native_pool);
                    let native_route = native_route.clone();
                    match stream {
                        ClientStream::Tcp(stream) => {
                            tokio::spawn(forward::handle_connection(
                                stream,
                                context,
                                handler,
                                ca,
                                native_pool,
                                native_route,
                                listen_addr,
                            ));
                        }
                        #[cfg(unix)]
                        ClientStream::Unix(stream) => {
                            tokio::spawn(forward::handle_connection(
                                stream,
                                context,
                                handler,
                                ca,
                                native_pool,
                                native_route,
                                listen_addr,
                            ));
                        }
                    }
                }
                () = &mut shutdown => {
                    tracing::info!("Proxy shutting down");
                    break;
                }
            }
        }

        Ok(())
    }

    /// Start the DNS proxy with a custom [`DnsHandler`] and run until the
    /// `shutdown` future resolves.
    ///
    /// The handler is cloned for every query.
    ///
    /// Only [`ProxyMode::Dns`] is supported.
    pub async fn start_with_dns_handler<H: DnsHandler>(
        self,
        handler: H,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        let ProxyMode::Dns { config } = self.config.mode else {
            return Err(Error::Other(
                "start_with_dns_handler is only supported in DNS mode".to_owned(),
            ));
        };
        dns::serve(
            self.config.addr,
            config,
            handler,
            self.config.event_tx,
            shutdown,
        )
        .await
        .map_err(Error::Io)
    }

    /// Serve DNS queries from one connection the caller has already
    /// established, with a custom [`DnsHandler`], until the peer closes it or
    /// the `shutdown` future resolves.
    ///
    /// Messages are framed as over TCP: each one is preceded by its length as
    /// two bytes (RFC 1035 section 4.2.2). `io` can be any bidirectional byte
    /// stream, such as a [`TcpStream`], a [`UnixStream`], or a child process's
    /// stdout and stdin combined with [`tokio::io::join`]. Queries are resolved
    /// concurrently and forwarded over TCP, on upstream connections reused for
    /// as long as `io` is served. Answers are written as they
    /// complete, possibly out of order: match them to queries by ID. At most 64
    /// queries are resolved at once, and no query is read while an answer
    /// cannot be written, so the peer must keep reading answers while it sends
    /// queries.
    ///
    /// Unlike connections accepted by [`Proxy::start_with_dns_handler`], this
    /// connection is never closed for being idle: the caller decides how long
    /// it lives. [`ProxyConfig::addr`] is ignored. Returns an error if the
    /// connection fails or ends mid-message.
    ///
    /// Only [`ProxyMode::Dns`] is supported.
    pub async fn serve_connection_with_dns_handler<S, H>(
        self,
        io: S,
        handler: H,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite,
        H: DnsHandler,
    {
        let ProxyMode::Dns { config } = self.config.mode else {
            return Err(Error::Other(
                "serve_connection_with_dns_handler is only supported in DNS mode".to_owned(),
            ));
        };
        let upstream = Arc::new(dns::TcpUpstream::new(config.upstream));
        tokio::select! {
            served = dns::serve_connection(io, config, upstream, handler, self.config.event_tx, None) => {
                served.map_err(Error::Io)
            }
            () = shutdown => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReverseListenerPlan {
    tcp: bool,
    #[cfg(feature = "http3")]
    http3: bool,
}

impl ReverseListenerPlan {
    const fn tcp_only() -> Self {
        Self {
            tcp: true,
            #[cfg(feature = "http3")]
            http3: false,
        }
    }
}

fn reverse_listener_plan(scheme: &str) -> Result<ReverseListenerPlan, Error> {
    match scheme {
        "http" => Ok(ReverseListenerPlan::tcp_only()),
        "https" => Ok(ReverseListenerPlan {
            tcp: true,
            #[cfg(feature = "http3")]
            http3: true,
        }),
        "http3" => {
            #[cfg(feature = "http3")]
            {
                Ok(ReverseListenerPlan {
                    tcp: false,
                    http3: true,
                })
            }
            #[cfg(not(feature = "http3"))]
            {
                Err(Error::Other(
                    "reverse:http3 requires the proxyapi/http3 feature".to_owned(),
                ))
            }
        }
        _ => Err(Error::Other(
            "reverse target scheme must be http, https, or http3".to_owned(),
        )),
    }
}

/// Connections the kernel may queue on a proxy listener before they are
/// accepted. Clients often reconnect together after a proxy restart, and
/// Tokio's default backlog of 128 makes the rest of such a burst wait for SYN
/// retransmissions. The kernel caps this at its own limit (`somaxconn`).
const TCP_LISTEN_BACKLOG: u32 = 4096;

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Match Tokio's listener binding behavior: on Windows SO_REUSEADDR would
    // allow another socket to bind an already active listener's address.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(TCP_LISTEN_BACKLOG)
}

/// Turn off Nagle's algorithm on a proxied TCP socket.
///
/// The proxy writes heads, body chunks and tunnel handshakes as separate
/// writes; with Nagle on, a small write that is already ready waits for the
/// acknowledgment of the previous one. This is a latency setting only, so a
/// failure is logged and the connection is still served.
pub(super) fn disable_nagle(stream: &TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!("Failed to disable Nagle's algorithm: {error}");
    }
}

/// Unsent bytes the kernel may queue on an accepted client socket
/// (`TCP_NOTSENT_LOWAT`). By default Linux lets the send buffer autotune up to
/// several megabytes (`net.ipv4.tcp_wmem`), most of which a slow reader leaves
/// unsent. Bytes already in flight do not count towards this limit, so the
/// congestion window keeps autotuning and fast or high-latency clients keep
/// their throughput.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT: u32 = 512 * 1024;

/// Make writes to a client wait once the kernel holds `TCP_NOTSENT_LOWAT`
/// unsent bytes for it.
///
/// The wait reaches the response body stream, so for a slow client the proxy
/// reads the upstream response only as fast as the client takes it instead of
/// filling a multi-megabyte kernel queue. This is a memory setting only, so a
/// failure is logged and the connection is still served. Other systems keep
/// their default: socket2 sets the option only on Linux and Android, and
/// setting it directly would need `unsafe`.
fn limit_unsent_bytes(stream: &TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = socket2::SockRef::from(stream).set_tcp_notsent_lowat(TCP_NOTSENT_LOWAT) {
        tracing::debug!("Failed to limit unsent TCP bytes: {error}");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
}

async fn accept_client(listener: Option<&Listener>) -> std::io::Result<(ClientStream, ClientInfo)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

#[cfg(feature = "http3")]
type H3ServerFuture = std::pin::Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'static>>;

#[cfg(feature = "http3")]
async fn poll_h3_server(server: &mut Option<H3ServerFuture>) -> Result<(), Error> {
    match server {
        Some(server) => server.await,
        None => std::future::pending().await,
    }
}

#[cfg(not(feature = "http3"))]
async fn poll_h3_server(_server: &mut Option<()>) -> Result<(), Error> {
    std::future::pending().await
}

/// Receive the next replay request, or wait forever when no channel is present.
///
/// Used in the `select!` loop to make the replay arm a no-op when the UI
/// hasn't provided a replay channel.
async fn recv_replay(rx: &mut Option<mpsc::Receiver<ProxiedRequest>>) -> Option<ProxiedRequest> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::DEFAULT_BODY_CAPTURE_LIMIT;
    use bytes::Bytes;
    use http::{Method, Version};
    use std::io;

    #[tokio::test]
    async fn bound_tcp_listener_keeps_its_address_exclusive() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = bind_tcp(addr.parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            assert_eq!(bind_tcp(addr).unwrap_err().kind(), io::ErrorKind::AddrInUse);
            let client = TcpStream::connect(addr).await.unwrap();
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_listener_queues_connection_bursts_before_accepting() {
        let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        // The kernel can clamp the requested backlog. Exercise the capacity
        // available on this host without changing its network configuration.
        let capacity = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
            .unwrap()
            .trim()
            .parse::<usize>()
            .unwrap()
            .min(512);
        let clients = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut clients = Vec::with_capacity(capacity);
            for _ in 0..capacity {
                clients.push(TcpStream::connect(addr).await.unwrap());
            }
            clients
        })
        .await
        .expect("connection burst must fit before the listener accepts clients");
        for client in clients {
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
        }
    }

    #[tokio::test]
    async fn accepted_tcp_sockets_are_configured() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = Listener::Tcp(listener).accept().await.unwrap();
        match accepted {
            ClientStream::Tcp(stream) => {
                assert!(stream.nodelay().unwrap());
                #[cfg(any(target_os = "linux", target_os = "android"))]
                assert_eq!(
                    socket2::SockRef::from(&stream).tcp_notsent_lowat().unwrap(),
                    TCP_NOTSENT_LOWAT
                );
            }
            #[cfg(unix)]
            ClientStream::Unix(_) => panic!("expected TCP socket"),
        }
    }

    #[test]
    fn benign_shutdown_error_detection_matches_expected_messages() {
        let shutting_down = io::Error::other("connection is shutting down");
        let unclean = io::Error::other("connection was not closed cleanly");
        let refused = io::Error::other("connection refused");

        assert!(is_benign_shutdown_error(&shutting_down));
        assert!(is_benign_shutdown_error(&unclean));
        assert!(!is_benign_shutdown_error(&refused));
    }

    #[test]
    fn proxy_new_stores_config() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let config = ProxyConfig {
            addr: "127.0.0.1:0".parse().unwrap(),
            mode: ProxyMode::Reverse {
                target: "http://example.test".parse().unwrap(),
            },
            event_tx,
            ca_dir: PathBuf::from("."),
            upstream_tls: UpstreamTlsConfig::Default,
            intercept: None,
            body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
            #[cfg(feature = "scripting")]
            script_path: None,
            replay_rx: None,
        };

        let proxy = Proxy::new(config);

        assert_eq!(proxy.config.addr.port(), 0);
        assert!(matches!(proxy.config.mode, ProxyMode::Reverse { .. }));
    }

    #[tokio::test]
    async fn recv_replay_reads_from_channel() {
        let (tx, rx) = mpsc::channel(1);
        let req = ProxiedRequest::new(
            Method::GET,
            "http://example.test/replay".parse().unwrap(),
            Version::HTTP_11,
            proxyapi_models::HeaderBlock::new(),
            Bytes::new(),
            1,
        );
        tx.send(req).await.unwrap();
        let mut rx = Some(rx);

        let received = recv_replay(&mut rx).await.unwrap();

        assert_eq!(received.uri().path(), "/replay");
    }

    #[tokio::test]
    async fn recv_replay_without_channel_waits_forever() {
        let mut rx = None;
        let result =
            tokio::time::timeout(std::time::Duration::from_millis(10), recv_replay(&mut rx)).await;

        assert!(result.is_err());
    }

    #[test]
    fn protocol_normalizer_preserves_ordered_header_invariants() {
        let mut headers = proxyapi_models::HeaderBlock::new();
        for (name, value) in [
            ("Host", "wrong-host.test"),
            ("Cookie", "a=1"),
            ("X-Keep", "first"),
            ("cookie", "b=2"),
            ("Connection", "x-remove, keep-alive"),
            ("X-Remove", "yes"),
            ("Keep-Alive", "timeout=5"),
            ("Transfer-Encoding", "chunked"),
            ("Upgrade", "websocket"),
        ] {
            headers.add(name, value).unwrap();
        }
        let mut request = crate::ProxyRequest::new(
            crate::RequestHead::new(
                Method::GET,
                "http://upstream.test/path".parse().unwrap(),
                Version::HTTP_2,
                headers,
            ),
            crate::ProxyBody::empty(),
        );

        prepare_upstream_protocol_request(&mut request, false).unwrap();

        assert_eq!(request.head.version, Version::HTTP_11);
        for removed in [
            "host",
            "connection",
            "x-remove",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
        ] {
            assert!(!request.head.headers.contains_key(removed), "{removed}");
        }
        assert_eq!(
            request.head.headers.get("cookie"),
            Some(b"a=1; b=2".as_slice())
        );
        assert_eq!(
            request.head.headers.get("x-keep"),
            Some(b"first".as_slice())
        );
    }

    #[test]
    fn prepare_upstream_upgrade_request_preserves_upgrade_headers() {
        let mut headers = proxyapi_models::HeaderBlock::new();
        for (name, value) in [
            ("Host", "wrong-host.test"),
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Proxy-Authorization", "Basic secret"),
        ] {
            headers.add(name, value).unwrap();
        }
        let mut request = crate::ProxyRequest::new(
            crate::RequestHead::new(
                Method::GET,
                "http://upstream.test/ws".parse().unwrap(),
                Version::HTTP_2,
                headers,
            ),
            crate::ProxyBody::empty(),
        );

        prepare_upstream_protocol_request(&mut request, true).unwrap();

        assert_eq!(request.head.version, Version::HTTP_11);
        assert!(!request.head.headers.contains_key("host"));
        assert!(!request.head.headers.contains_key("proxy-authorization"));
        assert_eq!(
            request.head.headers.get("connection"),
            Some(b"Upgrade".as_slice())
        );
        assert_eq!(
            request.head.headers.get("upgrade"),
            Some(b"websocket".as_slice())
        );
    }

    #[test]
    fn reverse_listener_selection_is_scheme_driven() {
        assert!(reverse_listener_plan("http").unwrap().tcp);

        let https = reverse_listener_plan("https").unwrap();
        assert!(https.tcp);
        #[cfg(feature = "http3")]
        assert!(https.http3);

        #[cfg(feature = "http3")]
        {
            let http3 = reverse_listener_plan("http3").unwrap();
            assert!(!http3.tcp);
            assert!(http3.http3);
        }
        #[cfg(not(feature = "http3"))]
        assert!(reverse_listener_plan("http3").is_err());

        assert!(reverse_listener_plan("quic").is_err());
    }
}

#[cfg(test)]
#[path = "tests/support.rs"]
mod test_support;
