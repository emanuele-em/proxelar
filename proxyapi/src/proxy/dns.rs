use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsTransport {
    Udp,
    Tcp,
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
                let event_tx = event_tx.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let served = serve_connection(
                        stream,
                        config,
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
                        DnsTransport::Tcp,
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
                    DnsTransport::Tcp => forward_tcp(&packet, config.upstream).await?,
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
    let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut response))
        .await
        .map_err(|_| upstream_timeout())??;
    response.truncate(length);
    Ok(response)
}

/// Forwards one query over a new TCP connection and reads its response.
///
/// Each query costs a handshake and a socket in TIME_WAIT, and holds its own
/// upstream connection while in flight. Pipelining over a few reused
/// connections (RFC 7766 section 6.2.1) would lift that, at the cost of
/// rewriting query IDs and reconnecting.
async fn forward_tcp(packet: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(upstream))
        .await
        .map_err(|_| upstream_timeout())??;
    write_frame(&mut stream, packet).await?;
    let response = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .map_err(|_| upstream_timeout())??
        .ok_or_else(|| invalid("DNS upstream closed without a response"))?;
    Ok(response)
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

    /// Accepts one framed query over TCP and answers with QR set.
    async fn tcp_upstream_echo() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = read_frame(&mut stream)
                .await
                .unwrap()
                .expect("one framed query");
            let parsed = parse_query(&frame).unwrap();
            assert_eq!(parsed.name.to_string(), "example.test");
            let mut response = frame;
            response[2] |= 0x80; // QR
            write_frame(&mut stream, &response).await.unwrap();
        });
        address
    }

    #[tokio::test]
    async fn tcp_queries_are_forwarded_over_tcp() {
        let upstream = tcp_upstream_echo().await;
        let config = DnsConfig::new(upstream);
        let (event_tx, _event_rx) = mpsc::channel(4);
        let response = resolve_packet(
            query("example.test", 1),
            config,
            ForwardAll,
            event_tx,
            DnsTransport::Tcp,
        )
        .await
        .unwrap();
        assert_eq!(response[2] & 0x80, 0x80);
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
        let task = tokio::spawn(serve_connection(
            server,
            config,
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
