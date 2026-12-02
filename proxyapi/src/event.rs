use proxyapi_models::{
    CapturedUdpExchange, DnsName, ProxiedRequest, ProxiedResponse, TcpChunk, WsFrame,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// An event emitted by the proxy for each completed request/response pair.
///
/// Variants are boxed to keep the enum size small.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProxyEvent {
    /// A request finished or was cancelled; body metadata marks incomplete captures.
    RequestComplete {
        /// Monotonically increasing event identifier.
        id: u64,
        /// The captured request.
        request: Box<ProxiedRequest>,
        /// The captured response.
        response: Box<ProxiedResponse>,
        /// Complete, flushed response capture, rewound to byte zero.
        ///
        /// Available only when disk capture is enabled and the entire body fit
        /// its limit. The response body metadata describes the empty in-memory
        /// preview; file-aware consumers can read the complete bytes here.
        /// Clones share the file cursor. The anonymous file is removed when its
        /// final owner closes it. Serialization retains only the preview.
        #[serde(skip)]
        body_file: Option<std::sync::Arc<std::fs::File>>,
        /// The exchange ended before the proxy had a response to capture: the
        /// client cancelled it (for example an HTTP/2 stream reset or a closed
        /// connection), or the proxy abandoned it after an error. `response` is
        /// then a synthetic, truncated `502 Bad Gateway`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cancelled: bool,
    },
    /// A request is held pending a UI decision (intercept mode).
    ///
    /// The proxy handler is paused until the UI calls
    /// [`InterceptConfig::resolve`](crate::intercept::InterceptConfig::resolve).
    /// The `id` matches the eventual [`RequestComplete`](Self::RequestComplete)
    /// event for the same flow.
    RequestIntercepted {
        /// Same ID that will appear in the `RequestComplete` event for this flow.
        id: u64,
        /// Snapshot of the captured request.
        request: Box<ProxiedRequest>,
    },
    /// A non-fatal error occurred during proxying.
    Error {
        /// Human-readable error description.
        message: String,
    },
    /// A WebSocket upgrade completed (101 Switching Protocols received).
    ///
    /// The `id` is shared with all subsequent [`WebSocketFrame`](Self::WebSocketFrame)
    /// and [`WebSocketClosed`](Self::WebSocketClosed) events for this connection.
    WebSocketConnected {
        id: u64,
        request: Box<ProxiedRequest>,
        /// The 101 response — contains `Sec-WebSocket-Accept`, negotiated subprotocol, etc.
        response: Box<ProxiedResponse>,
    },
    /// A single WebSocket frame was captured (either direction).
    WebSocketFrame {
        /// Matches the `id` of the [`WebSocketConnected`](Self::WebSocketConnected) event.
        conn_id: u64,
        frame: Box<WsFrame>,
    },
    /// The WebSocket connection closed (either side closed, or an error occurred).
    WebSocketClosed { conn_id: u64 },
    /// A raw TCP stream was opened because no higher-level protocol matched.
    TcpConnected {
        id: u64,
        target: String,
        opened_at: i64,
    },
    /// Bytes observed on a raw TCP stream.
    TcpData {
        stream_id: u64,
        chunk: Box<TcpChunk>,
    },
    /// A raw TCP stream closed.
    TcpClosed { stream_id: u64 },
    /// A DNS query was received by DNS proxy mode.
    DnsQuery {
        id: u64,
        name: DnsName,
        query_type: u16,
        time: i64,
    },
    /// A DNS response was returned to the client.
    DnsResponse {
        id: u64,
        answers: Vec<String>,
        overridden: bool,
    },
    /// A raw UDP request and its response from a fixed upstream target.
    UdpExchange { exchange: Box<CapturedUdpExchange> },
}

pub(crate) fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn reserve_ids_through(id: u64) {
    NEXT_ID.fetch_max(id.saturating_add(1), Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_next_id_increments() {
        let id1 = next_id();
        let id2 = next_id();
        assert!(id2 > id1);
    }

    #[test]
    fn reserving_existing_ids_moves_the_sequence_forward() {
        reserve_ids_through(1_000_000);
        assert!(next_id() > 1_000_000);
    }
}
