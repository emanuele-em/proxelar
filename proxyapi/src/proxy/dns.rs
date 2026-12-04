use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::event::{next_id, ProxyEvent};
use crate::handler::now_millis;
use crate::DnsName;

/// Queries one stream connection may have in flight. Past this, it stops
/// reading until an answer goes out, so a fast client is held back by flow
/// control instead of queueing queries in memory.
const MAX_IN_FLIGHT: usize = 64;

/// How long a TCP client may stay idle, or take to accept an answer, before
/// the proxy closes its connection. RFC 7766 section 6.2.3 asks servers to
/// close idle connections and leaves the value to them.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the upstream resolver has to accept a TCP connection, or to
/// answer a query.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle upstream TCP connections kept for reuse: enough for every query one
/// client connection can have in flight.
const MAX_IDLE_UPSTREAM_CONNECTIONS: usize = MAX_IN_FLIGHT;

/// How long an upstream TCP connection may stay unused and still be reused,
/// as in CoreDNS's `forward` plugin. Resolvers commonly close idle clients
/// after 30 seconds, so a reused connection is rarely one the resolver is
/// closing; [`TcpUpstream::forward`] retries a query that meets one.
const UPSTREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Trait for filtering queries in DNS proxy mode.
///
/// Implementations must be `Clone` because the proxy clones the handler
/// for each query.
///
/// Queries answered by a [`DnsConfig`] override never reach the handler.
/// Queries the handler does not forward are reported as a
/// [`ProxyEvent::DnsResponse`] with `overridden` set and no answers.
#[async_trait::async_trait]
pub trait DnsHandler: Clone + Send + Sync + 'static {
    /// Decide how to answer a query.
    ///
    /// `name` preserves the label bytes and case sent by the client.
    /// Use [`DnsName::is_subdomain_of`] to match a domain and its subdomains.
    /// `query_type` is the numeric QTYPE, e.g. 1 for A or 28 for AAAA.
    async fn handle_query(&self, name: &DnsName, query_type: u16) -> DnsDecision;
}

/// Returned by [`DnsHandler::handle_query`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsDecision {
    /// Forward the query to the upstream resolver.
    Forward,
    /// Answer with NXDOMAIN without contacting the upstream resolver.
    NxDomain,
}

/// [`DnsHandler`] that forwards every query.
#[derive(Clone, Copy)]
pub(crate) struct ForwardAll;

#[async_trait::async_trait]
impl DnsHandler for ForwardAll {
    async fn handle_query(&self, _name: &DnsName, _query_type: u16) -> DnsDecision {
        DnsDecision::Forward
    }
}

/// Transport a client query arrived on. Queries are forwarded to the
/// upstream resolver over the same transport, so a client that retries a
/// truncated UDP answer over TCP gets the full answer.
#[derive(Clone)]
pub(crate) enum DnsTransport {
    Udp,
    /// Forwarded over these connections to the upstream resolver.
    Tcp(Arc<TcpUpstream>),
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DnsConfig {
    pub upstream: SocketAddr,
    pub overrides: HashMap<DnsName, IpAddr>,
    pub ttl: u32,
}

impl DnsConfig {
    pub fn new(upstream: SocketAddr) -> Self {
        Self {
            upstream,
            overrides: HashMap::new(),
            ttl: 30,
        }
    }

    /// Override an exact DNS name, ignoring ASCII case.
    pub fn add_override(&mut self, name: DnsName, address: IpAddr) {
        self.overrides.insert(name, address);
    }
}

pub async fn serve<H: DnsHandler>(
    address: SocketAddr,
    config: DnsConfig,
    handler: H,
    event_tx: mpsc::Sender<ProxyEvent>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    if address.port() == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DNS mode requires an explicit port so the UDP and TCP listeners can share it",
        ));
    }
    let socket = Arc::new(UdpSocket::bind(address).await.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("DNS UDP socket on {address}: {error}"),
        )
    })?);
    let listener = super::bind_tcp(address).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("DNS TCP listener on {address}: {error}"),
        )
    })?;
    tracing::info!(
        "DNS proxy listening on {address} over UDP and TCP, upstream {}",
        config.upstream
    );
    let tcp_upstream = Arc::new(TcpUpstream::new(config.upstream));
    tokio::pin!(shutdown);
    let mut buffer = vec![0_u8; 65_535];
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (length, client) = received?;
                let packet = buffer[..length].to_vec();
                let socket = Arc::clone(&socket);
                let config = config.clone();
                let event_tx = event_tx.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Err(error) =
                        handle_packet(socket, client, packet, config, handler, event_tx).await
                    {
                        tracing::debug!("DNS request failed: {error}");
                    }
                });
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _client)) => stream,
                    Err(error) => {
                        tracing::warn!("Failed to accept DNS connection: {error}");
                        continue;
                    }
                };
                super::disable_nagle(&stream);
                super::limit_unsent_bytes(&stream);
                let config = config.clone();
                let tcp_upstream = Arc::clone(&tcp_upstream);
                let event_tx = event_tx.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let served = serve_connection(
                        stream,
                        config,
                        tcp_upstream,
                        handler,
                        event_tx,
                        Some(TCP_IDLE_TIMEOUT),
                    )
                    .await;
                    if let Err(error) = served {
                        tracing::debug!("DNS connection failed: {error}");
                    }
                });
            }
            () = &mut shutdown => return Ok(()),
        }
    }
}

async fn handle_packet<H: DnsHandler>(
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    packet: Vec<u8>,
    config: DnsConfig,
    handler: H,
    event_tx: mpsc::Sender<ProxyEvent>,
) -> std::io::Result<()> {
    let response = resolve_packet(packet, config, handler, event_tx, DnsTransport::Udp).await?;
    socket.send_to(&response, client).await?;
    Ok(())
}

/// Serves one client over a stream connection: framed queries in, framed
/// responses out, until the peer closes the connection.
///
/// Queries are resolved concurrently and answered as they complete,
/// possibly out of order (RFC 7766 section 6.2.1.1): clients match answers
/// by ID. A failed query, such as a malformed one or one the upstream does
/// not answer, is dropped, as over UDP. A read error, or EOF mid-frame, ends
/// the connection: the framing cannot resynchronize. After a clean EOF, the
/// queries already read are still answered.
///
/// With an `idle_timeout`, the connection is closed when the client takes
/// longer than that to accept an answer, or to send a complete query while
/// none is in flight: a slow upstream never costs the client its connection.
pub(crate) async fn serve_connection<S, H>(
    io: S,
    config: DnsConfig,
    upstream: Arc<TcpUpstream>,
    handler: H,
    event_tx: mpsc::Sender<ProxyEvent>,
    idle_timeout: Option<Duration>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite,
    H: DnsHandler,
{
    let (reader, mut writer) = tokio::io::split(io);
    // read_frame is not cancel-safe: the pending read lives across loop
    // iterations and hands the reader back when it completes.
    let mut reading = Box::pin(next_frame(reader));
    // Holds the reader while at the in-flight limit.
    let mut paused = None;
    let mut eof = false;
    let mut resolves = JoinSet::new();
    let mut deadline = idle_timeout.map(|timeout| Instant::now() + timeout);
    loop {
        let read = !eof && paused.is_none();
        tokio::select! {
            (reader, frame) = &mut reading, if read => match frame? {
                Some(frame) => {
                    resolves.spawn(resolve_packet(
                        frame,
                        config.clone(),
                        handler.clone(),
                        event_tx.clone(),
                        DnsTransport::Tcp(Arc::clone(&upstream)),
                    ));
                    deadline = None;
                    if resolves.len() < MAX_IN_FLIGHT {
                        reading = Box::pin(next_frame(reader));
                    } else {
                        paused = Some(reader);
                    }
                }
                None => eof = true,
            },
            Some(resolved) = resolves.join_next() => {
                match resolved {
                    Ok(Ok(response)) => {
                        let write = write_frame(&mut writer, &response);
                        match idle_timeout {
                            Some(timeout) => tokio::time::timeout(timeout, write)
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "DNS client did not accept an answer",
                                    )
                                })??,
                            None => write.await?,
                        }
                    }
                    Ok(Err(error)) => tracing::debug!("DNS stream query failed: {error}"),
                    Err(error) => tracing::debug!("DNS stream query task failed: {error}"),
                }
                if let Some(reader) = paused.take() {
                    reading = Box::pin(next_frame(reader));
                }
                if resolves.is_empty() {
                    deadline = idle_timeout.map(|timeout| Instant::now() + timeout);
                }
            }
            () = sleep_until(deadline) => {
                tracing::debug!("Closing idle DNS connection");
                return Ok(());
            }
        }
        if eof && resolves.is_empty() {
            return Ok(());
        }
    }
}

async fn next_frame<R: AsyncRead + Unpin>(mut reader: R) -> (R, std::io::Result<Option<Vec<u8>>>) {
    let frame = read_frame(&mut reader).await;
    (reader, frame)
}

/// Sleeps until `deadline`, or forever without one.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

pub(crate) async fn resolve_packet<H: DnsHandler>(
    packet: Vec<u8>,
    config: DnsConfig,
    handler: H,
    event_tx: mpsc::Sender<ProxyEvent>,
    arrival: DnsTransport,
) -> std::io::Result<Vec<u8>> {
    let query = parse_query(&packet)?;
    let id = next_id();
    let _ = event_tx.try_send(ProxyEvent::DnsQuery {
        id,
        name: query.name.clone(),
        query_type: query.query_type,
        time: now_millis(),
    });
    let override_address = config
        .overrides
        .get(&query.name)
        .copied()
        .filter(|address| {
            matches!(
                (query.query_type, address),
                (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))
            )
        });
    let (response, answers, overridden) = if let Some(address) = override_address {
        (
            override_response(&packet, &query, address, config.ttl)?,
            vec![address.to_string()],
            true,
        )
    } else {
        match handler.handle_query(&query.name, query.query_type).await {
            DnsDecision::Forward => {
                let response = match arrival {
                    DnsTransport::Udp => forward(&packet, config.upstream).await?,
                    DnsTransport::Tcp(upstream) => upstream.forward(&packet, &query).await?,
                };
                let answers = parse_answers(&response).unwrap_or_default();
                (response, answers, false)
            }
            DnsDecision::NxDomain => (nxdomain_response(&packet, &query)?, vec![], true),
        }
    };
    let _ = event_tx.try_send(ProxyEvent::DnsResponse {
        id,
        answers,
        overridden,
    });
    Ok(response)
}

fn upstream_timeout() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS upstream timeout")
}

async fn forward(packet: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let bind_address = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_address).await?;
    socket.connect(upstream).await?;
    socket.send(packet).await?;
    let mut response = vec![0_u8; 65_535];
    let length = tokio::time::timeout(UPSTREAM_TIMEOUT, socket.recv(&mut response))
        .await
        .map_err(|_| upstream_timeout())??;
    response.truncate(length);
    Ok(response)
}

/// TCP connections to the upstream resolver, kept open between queries
/// (RFC 7766 section 6.2.1).
///
/// A connection carries one query at a time, as in CoreDNS and dnsmasq, and
/// concurrent queries use separate connections. A response can then only
/// belong to the query on its connection: query IDs are not rewritten, and
/// a connection that fails or times out is dropped rather than left to
/// deliver a late answer to the next query. Without reuse, every query cost
/// a handshake and a local port held in TIME_WAIT for a minute or more,
/// which a few hundred queries a second exhaust.
///
/// Idle connections are checked when a query takes one, not by a timer. One
/// the resolver closes in the meantime stays open on this side until then,
/// or until the proxy stops.
pub(crate) struct TcpUpstream {
    address: SocketAddr,
    /// Oldest first.
    idle: Mutex<VecDeque<IdleConnection>>,
}

struct IdleConnection {
    stream: TcpStream,
    since: Instant,
}

impl TcpUpstream {
    pub(crate) fn new(address: SocketAddr) -> Self {
        Self {
            address,
            idle: Mutex::new(VecDeque::new()),
        }
    }

    /// Forwards `packet`, the parsed `query`, and returns the response.
    async fn forward(&self, packet: &[u8], query: &Query) -> std::io::Result<Vec<u8>> {
        if let Some(stream) = self.take_idle() {
            match exchange(stream, packet, query).await {
                Ok((stream, response)) => {
                    self.put_idle(stream);
                    return Ok(response);
                }
                // The resolver can close an idle connection just as it is
                // reused. Sending a query again is harmless, so retry once,
                // on a new connection, as hickory-resolver does.
                Err(error) if connection_closed(&error) => {
                    tracing::debug!("Reused DNS upstream connection closed, reconnecting: {error}");
                }
                Err(error) => return Err(error),
            }
        }
        let stream = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(self.address))
            .await
            .map_err(|_| upstream_timeout())??;
        super::disable_nagle(&stream);
        let (stream, response) = exchange(stream, packet, query).await?;
        self.put_idle(stream);
        Ok(response)
    }

    /// Takes the most recently used idle connection that is still open.
    /// Using the newest first lets connections beyond the current load
    /// expire.
    fn take_idle(&self) -> Option<TcpStream> {
        let mut idle = self.idle.lock().unwrap_or_else(|error| error.into_inner());
        while let Some(connection) = idle.pop_back() {
            if connection.since.elapsed() >= UPSTREAM_IDLE_TIMEOUT {
                // Every older connection has expired too.
                idle.clear();
                return None;
            }
            if is_open(&connection.stream) {
                return Some(connection.stream);
            }
        }
        None
    }

    fn put_idle(&self, stream: TcpStream) {
        let mut idle = self.idle.lock().unwrap_or_else(|error| error.into_inner());
        while idle
            .front()
            .is_some_and(|connection| connection.since.elapsed() >= UPSTREAM_IDLE_TIMEOUT)
        {
            idle.pop_front();
        }
        if idle.len() == MAX_IDLE_UPSTREAM_CONNECTIONS {
            idle.pop_front();
        }
        idle.push_back(IdleConnection {
            stream,
            since: Instant::now(),
        });
    }
}

/// Sends one query on `stream` and reads its response. The stream is handed
/// back for reuse only with a response that answers this query.
async fn exchange(
    mut stream: TcpStream,
    packet: &[u8],
    query: &Query,
) -> std::io::Result<(TcpStream, Vec<u8>)> {
    let response = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        write_frame(&mut stream, packet).await?;
        read_frame(&mut stream).await?.ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "DNS upstream closed without a response",
            )
        })
    })
    .await
    .map_err(|_| upstream_timeout())??;
    if !answers(packet, query, &response) {
        return Err(invalid("DNS upstream response does not match the query"));
    }
    Ok((stream, response))
}

/// Whether an idle connection can carry another query: the resolver has
/// neither closed it nor sent anything unasked.
fn is_open(stream: &TcpStream) -> bool {
    matches!(stream.try_read(&mut [0; 1]), Err(error) if error.kind() == ErrorKind::WouldBlock)
}

/// Whether `error` means the resolver closed the connection, rather than
/// failing to answer in time or answering wrongly.
fn connection_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    )
}

/// Whether `response` answers `packet`, whose parsed form is `query`: same
/// ID, the QR bit set, and the same question, with the name compared
/// without ASCII case. A response without a question, which resolvers may
/// send with FORMERR, is matched on its ID alone.
fn answers(packet: &[u8], query: &Query, response: &[u8]) -> bool {
    if response.len() < 12 || response[..2] != packet[..2] || response[2] & 0x80 == 0 {
        return false;
    }
    let name_end = query.question_end - 4;
    match u16::from_be_bytes([response[4], response[5]]) {
        0 => true,
        1 => response
            .get(12..query.question_end)
            .is_some_and(|question| {
                question[..name_end - 12].eq_ignore_ascii_case(&packet[12..name_end])
                    && question[name_end - 12..] == packet[name_end..query.question_end]
            }),
        _ => false,
    }
}

/// Reads one TCP-framed DNS message (RFC 1035 section 4.2.2).
///
/// Returns `None` when the peer closed the stream between messages. A
/// stream that ends mid-frame is an error.
async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>> {
    let mut length = [0_u8; 2];
    if stream.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut length[1..]).await?;
    let mut message = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut message).await?;
    Ok(Some(message))
}

/// Writes one TCP-framed DNS message (RFC 1035 section 4.2.2).
///
/// The prefix and the message go out in one write, as RFC 7766 section 8
/// recommends: with two, Nagle's algorithm holds the message until the
/// peer's delayed ACK of the prefix, tens of milliseconds per message.
async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> std::io::Result<()> {
    let length = u16::try_from(message.len())
        .map_err(|_| invalid("DNS message exceeds the 16-bit TCP length prefix"))?;
    let mut frame = Vec::with_capacity(2 + message.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(message);
    stream.write_all(&frame).await
}

struct Query {
    name: DnsName,
    query_type: u16,
    question_end: usize,
}

fn parse_query(packet: &[u8]) -> std::io::Result<Query> {
    if packet.len() < 17 {
        return Err(invalid("truncated DNS query"));
    }
    if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return Err(invalid("DNS query must contain exactly one question"));
    }
    let mut cursor = 12;
    let mut labels = Vec::new();
    loop {
        let Some(&length) = packet.get(cursor) else {
            return Err(invalid("truncated DNS name"));
        };
        cursor += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 || length > 63 {
            return Err(invalid("compressed/invalid DNS query name"));
        }
        let end = cursor.saturating_add(usize::from(length));
        let label = packet
            .get(cursor..end)
            .ok_or_else(|| invalid("truncated DNS label"))?;
        labels.push(label);
        cursor = end;
    }
    let question = packet
        .get(cursor..cursor + 4)
        .ok_or_else(|| invalid("truncated DNS question"))?;
    Ok(Query {
        name: DnsName::from_labels(labels)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?,
        query_type: u16::from_be_bytes([question[0], question[1]]),
        question_end: cursor + 4,
    })
}

fn parse_answers(packet: &[u8]) -> std::io::Result<Vec<String>> {
    let header = packet
        .get(..12)
        .ok_or_else(|| invalid("truncated DNS response header"))?;
    let question_count = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let answer_count = usize::from(u16::from_be_bytes([header[6], header[7]]));
    let mut cursor = 12;
    for _ in 0..question_count {
        cursor = skip_name(packet, cursor)?;
        cursor = cursor
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| invalid("truncated DNS response question"))?;
    }

    let mut answers = Vec::new();
    for _ in 0..answer_count {
        cursor = skip_name(packet, cursor)?;
        let fields = packet
            .get(cursor..cursor + 10)
            .ok_or_else(|| invalid("truncated DNS answer"))?;
        let record_type = u16::from_be_bytes([fields[0], fields[1]]);
        let data_length = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
        cursor += 10;
        let data = packet
            .get(cursor..cursor + data_length)
            .ok_or_else(|| invalid("truncated DNS answer data"))?;
        match (record_type, data) {
            (1, [a, b, c, d]) => {
                answers.push(std::net::Ipv4Addr::new(*a, *b, *c, *d).to_string());
            }
            (28, data) if data.len() == 16 => {
                let octets: [u8; 16] = data
                    .try_into()
                    .map_err(|_| invalid("invalid DNS IPv6 answer"))?;
                answers.push(std::net::Ipv6Addr::from(octets).to_string());
            }
            _ => {}
        }
        cursor += data_length;
    }
    Ok(answers)
}

fn skip_name(packet: &[u8], mut cursor: usize) -> std::io::Result<usize> {
    loop {
        let length = *packet
            .get(cursor)
            .ok_or_else(|| invalid("truncated DNS name"))?;
        if length & 0xc0 == 0xc0 {
            return cursor
                .checked_add(2)
                .filter(|end| *end <= packet.len())
                .ok_or_else(|| invalid("truncated DNS name pointer"));
        }
        if length & 0xc0 != 0 || length > 63 {
            return Err(invalid("invalid DNS name"));
        }
        cursor += 1;
        if length == 0 {
            return Ok(cursor);
        }
        cursor = cursor
            .checked_add(usize::from(length))
            .filter(|end| *end <= packet.len())
            .ok_or_else(|| invalid("truncated DNS name label"))?;
    }
}

fn override_response(
    packet: &[u8],
    query: &Query,
    address: IpAddr,
    ttl: u32,
) -> std::io::Result<Vec<u8>> {
    let mut response = packet
        .get(..query.question_end)
        .ok_or_else(|| invalid("truncated DNS question"))?
        .to_vec();
    response[2] |= 0x80; // QR
    response[3] = (response[3] & 0x10) | 0x80;
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response[8..12].fill(0);
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&query.query_type.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    match address {
        IpAddr::V4(address) => {
            response.extend_from_slice(&4_u16.to_be_bytes());
            response.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            response.extend_from_slice(&16_u16.to_be_bytes());
            response.extend_from_slice(&address.octets());
        }
    }
    Ok(response)
}

fn nxdomain_response(packet: &[u8], query: &Query) -> std::io::Result<Vec<u8>> {
    let mut response = packet
        .get(..query.question_end)
        .ok_or_else(|| invalid("truncated DNS question"))?
        .to_vec();
    response[2] |= 0x80; // QR
    response[3] = (response[3] & 0x10) | 0x83;
    response[6..12].fill(0); // ANCOUNT, NSCOUNT, ARCOUNT
    Ok(response)
}

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn query(name: &str, query_type: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(u8::try_from(label.len()).unwrap());
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&query_type.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet
    }

    #[test]
    fn parses_query_and_builds_ipv4_and_ipv6_overrides() {
        let packet = query("api.example.test", 1);
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(parsed.name.to_string(), "api.example.test");
        assert_eq!(parsed.query_type, 1);
        let response = override_response(
            &packet,
            &parsed,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            60,
        )
        .unwrap();
        assert_eq!(&response[6..8], &[0, 1]);
        assert_eq!(&response[response.len() - 4..], &[127, 0, 0, 1]);
        assert_eq!(parse_answers(&response).unwrap(), ["127.0.0.1"]);

        let packet = query("v6.example.test", 28);
        let parsed = parse_query(&packet).unwrap();
        let response =
            override_response(&packet, &parsed, IpAddr::V6(Ipv6Addr::LOCALHOST), 60).unwrap();
        assert_eq!(
            &response[response.len() - 16..],
            &Ipv6Addr::LOCALHOST.octets()
        );
        assert_eq!(parse_answers(&response).unwrap(), ["::1"]);
    }

    #[test]
    fn config_matches_override_names_case_insensitively() {
        let mut config = DnsConfig::new("1.1.1.1:53".parse().unwrap());
        config.add_override(
            "API.Example.Test.".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        );
        assert_eq!(
            config.overrides[&"api.example.test".parse::<DnsName>().unwrap()],
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn parses_root_binary_labels_and_enforces_the_wire_name_limit() {
        let mut packet = vec![0_u8; 12];
        packet[5] = 1;
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse_query(&packet).unwrap().name.labels().is_empty());

        packet.truncate(12);
        packet.extend_from_slice(&[3, 0xff, b'.', b'\\', 0, 0, 1, 0, 1]);
        let name = parse_query(&packet).unwrap().name;
        assert_eq!(name.labels(), &[vec![0xff, b'.', b'\\']]);

        packet.truncate(12);
        for length in [63, 63, 63, 61] {
            packet.push(length);
            packet.extend(std::iter::repeat_n(b'a', usize::from(length)));
        }
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse_query(&packet).is_ok());
        packet[12 + 3 * 64] = 62;
        packet.insert(packet.len() - 5, b'a');
        assert!(parse_query(&packet).is_err());
    }

    #[tokio::test]
    async fn overrides_do_not_match_dots_embedded_in_a_label() {
        #[derive(Clone)]
        struct BlockAll;

        #[async_trait::async_trait]
        impl DnsHandler for BlockAll {
            async fn handle_query(&self, _name: &DnsName, _query_type: u16) -> DnsDecision {
                DnsDecision::NxDomain
            }
        }

        let mut config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        config.add_override(
            "example.test".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let mut packet = query("example.test", 1);
        // Encode the same text in one label, rather than two.
        packet[12] = 12;
        packet[20] = b'.';
        let response = resolve_packet(
            packet.clone(),
            config.clone(),
            BlockAll,
            event_tx.clone(),
            DnsTransport::Udp,
        )
        .await
        .unwrap();
        assert_eq!(response[3] & 0x0f, 3);
        assert_eq!(&response[6..8], &[0, 0]);
        let ProxyEvent::DnsQuery { name, .. } = event_rx.recv().await.unwrap() else {
            panic!("expected DNS query event");
        };
        assert_eq!(name.labels(), &[b"example.test".to_vec()]);

        // Escaped configuration can target that literal label explicitly.
        config.add_override(
            r"example\.test".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let response = resolve_packet(packet, config, BlockAll, event_tx, DnsTransport::Udp)
            .await
            .unwrap();
        assert_eq!(response[3] & 0x0f, 0);
        assert_eq!(parse_answers(&response).unwrap(), ["127.0.0.1"]);
    }

    #[tokio::test]
    async fn override_packet_is_returned_and_emits_query_and_response_events() {
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        config.add_override(
            "api.example.test".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let (event_tx, mut event_rx) = mpsc::channel(4);

        handle_packet(
            Arc::clone(&listener),
            client.local_addr().unwrap(),
            query("api.example.test", 1),
            config,
            ForwardAll,
            event_tx,
        )
        .await
        .unwrap();

        let mut response = [0_u8; 512];
        let length = client.recv(&mut response).await.unwrap();
        assert_eq!(parse_answers(&response[..length]).unwrap(), ["127.0.0.1"]);
        let ProxyEvent::DnsQuery { id, name, .. } = event_rx.recv().await.unwrap() else {
            panic!("expected DNS query event");
        };
        assert_eq!(name.to_string(), "api.example.test");
        let ProxyEvent::DnsResponse {
            id: response_id,
            overridden,
            ..
        } = event_rx.recv().await.unwrap()
        else {
            panic!("expected DNS response event");
        };
        assert_eq!(response_id, id);
        assert!(overridden);
    }

    #[test]
    fn rejects_truncated_and_malformed_dns_packets() {
        assert_eq!(
            parse_query(&[]).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );

        let mut packet = vec![0_u8; 17];
        assert!(parse_query(&packet).is_err());
        packet[5] = 1;
        packet[12] = 0xc0;
        assert!(parse_query(&packet).is_err());
        packet[12] = 64;
        assert!(parse_query(&packet).is_err());

        let mut missing_question = vec![0_u8; 12];
        missing_question[5] = 1;
        missing_question.push(0);
        assert!(parse_query(&missing_question).is_err());

        assert!(parse_answers(&[]).is_err());
        let mut missing_name = vec![0_u8; 12];
        missing_name[5] = 1;
        assert!(parse_answers(&missing_name).is_err());
        let mut invalid_name = vec![0_u8; 12];
        invalid_name[7] = 1;
        invalid_name.push(64);
        assert!(parse_answers(&invalid_name).is_err());
        let mut truncated_pointer = vec![0_u8; 12];
        truncated_pointer[7] = 1;
        truncated_pointer.push(0xc0);
        assert!(parse_answers(&truncated_pointer).is_err());

        let mut missing_fields = vec![0_u8; 12];
        missing_fields[7] = 1;
        missing_fields.push(0);
        assert!(parse_answers(&missing_fields).is_err());

        let mut missing_data = vec![0_u8; 12];
        missing_data[7] = 1;
        missing_data.push(0);
        missing_data.extend_from_slice(&1_u16.to_be_bytes());
        missing_data.extend_from_slice(&1_u16.to_be_bytes());
        missing_data.extend_from_slice(&30_u32.to_be_bytes());
        missing_data.extend_from_slice(&4_u16.to_be_bytes());
        assert!(parse_answers(&missing_data).is_err());

        let mut ignored_record = vec![0_u8; 12];
        ignored_record[7] = 1;
        ignored_record.push(0);
        ignored_record.extend_from_slice(&16_u16.to_be_bytes());
        ignored_record.extend_from_slice(&1_u16.to_be_bytes());
        ignored_record.extend_from_slice(&30_u32.to_be_bytes());
        ignored_record.extend_from_slice(&1_u16.to_be_bytes());
        ignored_record.push(b'x');
        assert!(parse_answers(&ignored_record).unwrap().is_empty());

        let parsed = Query {
            name: "example.test".parse().unwrap(),
            query_type: 1,
            question_end: 100,
        };
        assert!(override_response(
            &query("example.test", 1),
            &parsed,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            30
        )
        .is_err());
        assert!(nxdomain_response(&query("example.test", 1), &parsed).is_err());
    }

    #[test]
    fn nxdomain_response_echoes_question_without_records() {
        let mut packet = query("blocked.example.test", 1);
        let question_end = packet.len();
        // EDNS OPT record in the additional section.
        packet[11] = 1;
        packet.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let parsed = parse_query(&packet).unwrap();

        let response = nxdomain_response(&packet, &parsed).unwrap();

        assert_eq!(&response[..2], &packet[..2]); // ID
        assert_eq!(response[2] & 0x80, 0x80); // QR
        assert_eq!(response[3] & 0x8f, 0x83); // RA, RCODE = NXDOMAIN
        assert_eq!(&response[4..6], &[0, 1]); // QDCOUNT
        assert_eq!(&response[6..12], &[0; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
        assert_eq!(&response[12..], &packet[12..question_end]);
    }

    #[test]
    fn synthesized_responses_do_not_echo_query_ad_z_or_rcode() {
        let mut hostile = query("ad.example.test", 1);
        // RA|Z|AD|CD and a garbage RCODE, straight from the client.
        hostile[3] = 0xf3;
        let parsed = parse_query(&hostile).unwrap();

        let nxdomain = nxdomain_response(&hostile, &parsed).unwrap();
        assert_eq!(nxdomain[3], 0x93); // RA|CD, RCODE = NXDOMAIN

        let answer =
            override_response(&hostile, &parsed, IpAddr::V4(Ipv4Addr::LOCALHOST), 30).unwrap();
        assert_eq!(answer[3], 0x90); // RA|CD, RCODE = NOERROR

        // Without CD in the query, nothing of byte 3 survives.
        let mut clean = query("clean.example.test", 1);
        clean[3] = 0x20; // AD
        let parsed = parse_query(&clean).unwrap();
        assert_eq!(nxdomain_response(&clean, &parsed).unwrap()[3], 0x83);
        assert_eq!(
            override_response(&clean, &parsed, IpAddr::V4(Ipv4Addr::LOCALHOST), 30).unwrap()[3],
            0x80
        );
    }

    /// A TCP resolver that answers the `query`-th query (from 0) on the
    /// `connection`-th connection it accepted with `reply`, or closes that
    /// connection when `reply` returns `None`. Returns its address and the
    /// number of connections it has accepted.
    async fn tcp_resolver(
        reply: fn(connection: usize, query: usize, packet: Vec<u8>) -> Option<Vec<u8>>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let connection = counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    for query in 0.. {
                        let Ok(Some(packet)) = read_frame(&mut stream).await else {
                            return;
                        };
                        let Some(response) = reply(connection, query, packet) else {
                            return;
                        };
                        write_frame(&mut stream, &response).await.unwrap();
                    }
                });
            }
        });
        (address, accepted)
    }

    /// Answers a query by echoing it with the QR bit set.
    fn echo(mut packet: Vec<u8>) -> Vec<u8> {
        packet[2] |= 0x80;
        packet
    }

    async fn forward_tcp(upstream: &Arc<TcpUpstream>, name: &str) -> std::io::Result<Vec<u8>> {
        let (event_tx, _events) = mpsc::channel(4);
        resolve_packet(
            query(name, 1),
            DnsConfig::new(upstream.address),
            ForwardAll,
            event_tx,
            DnsTransport::Tcp(Arc::clone(upstream)),
        )
        .await
    }

    fn accepted(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn tcp_queries_reuse_one_upstream_connection() {
        let (address, connections) = tcp_resolver(|_, _, packet| Some(echo(packet))).await;
        let upstream = Arc::new(TcpUpstream::new(address));
        for name in ["a.test", "b.test", "c.test"] {
            let response = forward_tcp(&upstream, name).await.unwrap();
            assert_eq!(response, echo(query(name, 1)));
        }
        assert_eq!(accepted(&connections), 1);
    }

    #[tokio::test]
    async fn concurrent_tcp_queries_use_separate_upstream_connections() {
        let (address, connections) = tcp_resolver(|_, _, packet| Some(echo(packet))).await;
        let upstream = Arc::new(TcpUpstream::new(address));
        for _ in 0..2 {
            let (first, second) = tokio::join!(
                forward_tcp(&upstream, "a.test"),
                forward_tcp(&upstream, "b.test")
            );
            assert_eq!(first.unwrap(), echo(query("a.test", 1)));
            assert_eq!(second.unwrap(), echo(query("b.test", 1)));
            // The second round reuses both connections.
            assert_eq!(accepted(&connections), 2);
        }
    }

    #[tokio::test]
    async fn tcp_query_is_retried_once_when_a_reused_connection_closes() {
        // The first connection answers one query and closes on the next.
        let (address, connections) = tcp_resolver(|connection, query, packet| {
            (connection > 0 || query == 0).then(|| echo(packet))
        })
        .await;
        let upstream = Arc::new(TcpUpstream::new(address));
        forward_tcp(&upstream, "a.test").await.unwrap();
        let response = forward_tcp(&upstream, "b.test").await.unwrap();
        assert_eq!(response, echo(query("b.test", 1)));
        assert_eq!(accepted(&connections), 2);
    }

    #[tokio::test]
    async fn tcp_query_on_a_new_connection_is_not_retried() {
        let (address, connections) = tcp_resolver(|_, _, _| None).await;
        let upstream = Arc::new(TcpUpstream::new(address));
        let error = forward_tcp(&upstream, "a.test").await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(accepted(&connections), 1);
    }

    #[tokio::test]
    async fn mismatched_tcp_answer_fails_and_its_connection_is_not_reused() {
        // The first connection answers with another query's ID.
        let (address, connections) = tcp_resolver(|connection, _, packet| {
            let mut response = echo(packet);
            if connection == 0 {
                response[1] ^= 1;
            }
            Some(response)
        })
        .await;
        let upstream = Arc::new(TcpUpstream::new(address));
        let error = forward_tcp(&upstream, "a.test").await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        forward_tcp(&upstream, "b.test").await.unwrap();
        assert_eq!(accepted(&connections), 2);
    }

    #[tokio::test]
    async fn expired_idle_tcp_upstream_connections_are_not_reused() {
        let (address, connections) = tcp_resolver(|_, _, packet| Some(echo(packet))).await;
        let upstream = Arc::new(TcpUpstream::new(address));
        forward_tcp(&upstream, "a.test").await.unwrap();
        upstream.idle.lock().unwrap().back_mut().unwrap().since -= UPSTREAM_IDLE_TIMEOUT;
        forward_tcp(&upstream, "b.test").await.unwrap();
        assert_eq!(accepted(&connections), 2);
        assert_eq!(upstream.idle.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn tcp_upstream_keeps_a_bounded_number_of_idle_connections() {
        let (address, _) = tcp_resolver(|_, _, packet| Some(echo(packet))).await;
        let upstream = TcpUpstream::new(address);
        for _ in 0..=MAX_IDLE_UPSTREAM_CONNECTIONS {
            upstream.put_idle(TcpStream::connect(address).await.unwrap());
        }
        assert_eq!(
            upstream.idle.lock().unwrap().len(),
            MAX_IDLE_UPSTREAM_CONNECTIONS
        );
    }

    #[tokio::test]
    async fn idle_connections_closed_by_the_resolver_are_not_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        assert!(is_open(&stream));
        drop(server);
        tokio::time::timeout(Duration::from_secs(5), async {
            while is_open(&stream) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a closed connection is still reported open");
    }

    #[test]
    fn responses_must_answer_their_query() {
        let packet = query("Example.test", 65);
        let parsed = parse_query(&packet).unwrap();
        let answers_with = |edit: fn(&mut Vec<u8>)| {
            let mut response = echo(packet.clone());
            edit(&mut response);
            answers(&packet, &parsed, &response)
        };
        assert!(answers_with(|_| {}));
        // Resolvers may change the case of the name (draft-vixie-dnsext-dns0x20).
        assert!(answers_with(|response| response[13] = b'e'));
        // FORMERR without a question.
        assert!(answers_with(|response| {
            response[5] = 0;
            response.truncate(12);
        }));

        assert!(!answers_with(|response| response[2] &= 0x7f));
        assert!(!answers_with(|response| response[1] ^= 1));
        assert!(!answers_with(|response| response[14] = b'y'));
        // The type is compared exactly: 65 (HTTPS) is not 97.
        assert!(!answers_with(|response| {
            let type_low = response.len() - 3;
            response[type_low] = 97;
        }));
        assert!(!answers_with(|response| response.truncate(20)));
        assert!(!answers_with(|response| response[5] = 2));
        assert!(!answers(&packet, &parsed, &packet[..11]));
    }

    #[tokio::test]
    async fn tcp_frames_round_trip_and_fail_closed_on_truncation() {
        let (mut a, mut b) = tokio::io::duplex(64);

        // Round trip one framed message.
        let message = query("example.test", 1);
        write_frame(&mut a, &message).await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap().unwrap(), message);

        // Clean EOF between frames ends the stream.
        drop(a);
        assert_eq!(read_frame(&mut b).await.unwrap(), None);

        // A length prefix that promises more than the peer sends errors.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 4, 0xaa, 0xbb]).await.unwrap();
        drop(a);
        assert!(read_frame(&mut b).await.is_err());

        // Messages that do not fit the 16-bit prefix are refused.
        assert!(write_frame(&mut b, &vec![0_u8; 65_536]).await.is_err());
    }

    /// Records every write it is handed, accepting each one whole.
    #[derive(Default)]
    struct RecordingWriter(Vec<Vec<u8>>);

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.push(buf.to_vec());
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn tcp_frames_go_out_in_a_single_write() {
        let message = query("example.test", 1);
        let mut writer = RecordingWriter::default();
        write_frame(&mut writer, &message).await.unwrap();

        let [frame] = writer.0.as_slice() else {
            panic!("expected one write, got {}", writer.0.len());
        };
        assert_eq!(
            &frame[..2],
            &u16::try_from(message.len()).unwrap().to_be_bytes()
        );
        assert_eq!(&frame[2..], message.as_slice());
    }

    /// Answers NXDOMAIN, but holds each query for a name under `slow.test`
    /// until the test adds a permit to the semaphore.
    #[derive(Clone)]
    struct Gated(Arc<tokio::sync::Semaphore>);

    impl Gated {
        fn new() -> Self {
            Self(Arc::new(tokio::sync::Semaphore::new(0)))
        }
    }

    #[async_trait::async_trait]
    impl DnsHandler for Gated {
        async fn handle_query(&self, name: &DnsName, _query_type: u16) -> DnsDecision {
            if name.is_subdomain_of(&"slow.test".parse().unwrap()) {
                self.0.acquire().await.unwrap().forget();
            }
            DnsDecision::NxDomain
        }
    }

    struct Connection {
        client: tokio::io::DuplexStream,
        task: tokio::task::JoinHandle<std::io::Result<()>>,
        events: mpsc::Receiver<ProxyEvent>,
    }

    /// Serves the server end of an in-memory connection with `handler`.
    fn connect<H: DnsHandler>(
        config: DnsConfig,
        handler: H,
        idle_timeout: Option<Duration>,
        buffer: usize,
    ) -> Connection {
        let (client, server) = tokio::io::duplex(buffer);
        let (event_tx, events) = mpsc::channel(256);
        let upstream = Arc::new(TcpUpstream::new(config.upstream));
        let task = tokio::spawn(serve_connection(
            server,
            config,
            upstream,
            handler,
            event_tx,
            idle_timeout,
        ));
        Connection {
            client,
            task,
            events,
        }
    }

    fn query_id(id: u16, name: &str) -> Vec<u8> {
        let mut packet = query(name, 1);
        packet[..2].copy_from_slice(&id.to_be_bytes());
        packet
    }

    /// Reads one framed answer and returns its ID.
    async fn answer_id<S: AsyncRead + Unpin>(stream: &mut S) -> u16 {
        let answer = tokio::time::timeout(Duration::from_secs(5), read_frame(stream))
            .await
            .expect("no answer in time")
            .unwrap()
            .expect("framed answer");
        u16::from_be_bytes([answer[0], answer[1]])
    }

    fn count_queries(events: &mut mpsc::Receiver<ProxyEvent>) -> usize {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter(|event| matches!(event, ProxyEvent::DnsQuery { .. }))
            .count()
    }

    /// Waits for the connection to end, failing instead of hanging.
    async fn closed(task: tokio::task::JoinHandle<std::io::Result<()>>) -> std::io::Result<()> {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("connection still open")
            .unwrap()
    }

    #[tokio::test]
    async fn connection_answers_framed_queries_until_eof() {
        let mut config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        config.add_override(
            "api.example.test".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let Connection {
            mut client,
            task,
            mut events,
        } = connect(config, ForwardAll, None, 1024);

        write_frame(&mut client, &query("api.example.test", 1))
            .await
            .unwrap();
        let response = read_frame(&mut client)
            .await
            .unwrap()
            .expect("framed response");
        assert_eq!(parse_answers(&response).unwrap(), ["127.0.0.1"]);

        drop(client);
        closed(task).await.unwrap();
        let ProxyEvent::DnsQuery { name, .. } = events.recv().await.unwrap() else {
            panic!("expected DNS query event");
        };
        assert_eq!(name.to_string(), "api.example.test");
        let ProxyEvent::DnsResponse { overridden, .. } = events.recv().await.unwrap() else {
            panic!("expected DNS response event");
        };
        assert!(overridden);
    }

    #[tokio::test]
    async fn connection_answers_queries_as_they_complete() {
        let handler = Gated::new();
        let release = Arc::clone(&handler.0);
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let mut connection = connect(config, handler, None, 1024);

        write_frame(&mut connection.client, &query_id(1, "a.slow.test"))
            .await
            .unwrap();
        write_frame(&mut connection.client, &query_id(2, "fast.test"))
            .await
            .unwrap();
        assert_eq!(answer_id(&mut connection.client).await, 2);
        release.add_permits(1);
        assert_eq!(answer_id(&mut connection.client).await, 1);
    }

    #[tokio::test]
    async fn connection_survives_failed_queries() {
        // An upstream that closes every connection without an answer.
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = DnsConfig::new(upstream.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream.accept().await {
                drop(stream);
            }
        });
        config.add_override(
            "api.example.test".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let mut connection = connect(config, ForwardAll, None, 1024);

        // Four bytes cannot hold a DNS header plus a question.
        write_frame(&mut connection.client, &[0_u8; 4])
            .await
            .unwrap();
        // Forwarded to that upstream: no answer.
        write_frame(&mut connection.client, &query_id(1, "example.test"))
            .await
            .unwrap();
        write_frame(&mut connection.client, &query_id(2, "api.example.test"))
            .await
            .unwrap();
        assert_eq!(answer_id(&mut connection.client).await, 2);
    }

    #[tokio::test]
    async fn connection_closes_on_truncated_frames() {
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let mut connection = connect(config, ForwardAll, None, 1024);

        // EOF right after a prefix promising 40 bytes.
        connection.client.write_all(&[0, 40]).await.unwrap();
        drop(connection.client);
        let error = closed(connection.task).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test(start_paused = true)]
    async fn connection_answers_queries_read_before_eof() {
        let handler = Gated::new();
        let release = Arc::clone(&handler.0);
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let mut connection = connect(config, handler, None, 1024);

        write_frame(&mut connection.client, &query_id(1, "a.slow.test"))
            .await
            .unwrap();
        connection.client.shutdown().await.unwrap();
        // Paused time only advances once the server has nothing left to do.
        tokio::time::sleep(Duration::from_secs(1)).await;
        release.add_permits(1);
        assert_eq!(answer_id(&mut connection.client).await, 1);
        closed(connection.task).await.unwrap();
        assert_eq!(read_frame(&mut connection.client).await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn connection_stops_reading_at_the_in_flight_limit() {
        let handler = Gated::new();
        let release = Arc::clone(&handler.0);
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let mut connection = connect(config, handler, None, 64 * 1024);

        for id in 0..=MAX_IN_FLIGHT {
            let id = u16::try_from(id).unwrap();
            write_frame(&mut connection.client, &query_id(id, "a.slow.test"))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(count_queries(&mut connection.events), MAX_IN_FLIGHT);

        release.add_permits(1);
        answer_id(&mut connection.client).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(count_queries(&mut connection.events), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn connection_closes_without_a_complete_query_in_time() {
        // Idle, then stalled one byte into a query.
        for sent in [&[][..], &[0][..]] {
            let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
            let idle = Some(Duration::from_secs(30));
            let mut connection = connect(config, ForwardAll, idle, 1024);
            connection.client.write_all(sent).await.unwrap();

            tokio::time::sleep(Duration::from_secs(29)).await;
            assert!(!connection.task.is_finished());
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(connection.task.is_finished());
            closed(connection.task).await.unwrap();
            assert_eq!(read_frame(&mut connection.client).await.unwrap(), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connection_idle_clock_waits_for_answers_in_flight() {
        let handler = Gated::new();
        let release = Arc::clone(&handler.0);
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let idle = Some(Duration::from_secs(30));
        let mut connection = connect(config, handler, idle, 1024);

        write_frame(&mut connection.client, &query_id(1, "a.slow.test"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        release.add_permits(1);
        assert_eq!(answer_id(&mut connection.client).await, 1);

        // The clock restarts once nothing is in flight.
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(!connection.task.is_finished());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(connection.task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn connection_closes_when_answers_are_not_read() {
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let idle = Some(Duration::from_secs(30));
        // The NXDOMAIN answer does not fit the client's 16-byte buffer.
        let mut connection = connect(config, Gated::new(), idle, 16);

        write_frame(&mut connection.client, &query_id(1, "fast.test"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(!connection.task.is_finished());
        let error = closed(connection.task).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn serve_rejects_port_zero() {
        let config = DnsConfig::new("127.0.0.1:9".parse().unwrap());
        let (event_tx, _event_rx) = mpsc::channel(1);
        let address = "127.0.0.1:0".parse().unwrap();
        let error = serve(address, config, ForwardAll, event_tx, async {})
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}
