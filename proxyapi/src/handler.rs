use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt as _;
use http::{Request, Response};
use proxelar_proto::{
    BodyFrame, CollectedBody, ErrorKind, ProtocolError, ProxyRequest, ProxyResponse, RequestHead,
    ResponseHead,
};
use proxyapi_models::{BodyMetadata, HeaderBlock, HeaderField, ProxiedRequest, ProxiedResponse};
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};

use crate::body::{self, BodyCapture, BodySnapshot, ProxyBody};
use crate::event::{next_id, ProxyEvent};
use crate::intercept::{InterceptConfig, InterceptDecision};
use crate::{HttpContext, HttpHandler, RequestOrResponse};

/// Default body capture limit.
///
/// `None` keeps the default mitmproxy-style behavior: buffer complete HTTP
/// bodies for capture/editing unless the user configures an explicit limit.
pub const DEFAULT_BODY_CAPTURE_LIMIT: Option<usize> = None;

enum BodyCollection {
    Complete(CollectedBody),
    Exceeded { captured: Bytes, body: ProxyBody },
    Failed { captured: Bytes, body: ProxyBody },
}

enum RequestBody {
    Buffered(CollectedBody),
    Streaming { captured: Bytes, body: ProxyBody },
}

enum CompatRequestOrResponse {
    Request(Request<ProxyBody>),
    Response(Response<ProxyBody>),
}

/// Lossless headers retained while a message passes through the temporary
/// `http` compatibility layer.
///
/// `HeaderMap` groups duplicate field names, so it cannot represent global
/// interleaving such as `A: 1, B: 2, A: 3`. The compatibility snapshot lets
/// us detect whether a legacy consumer actually changed the map. If it did
/// not, the original ordered block is forwarded and captured byte-for-byte.
#[derive(Clone, Debug)]
struct PreservedHeaders {
    ordered: HeaderBlock,
    compatibility: http::HeaderMap,
}

#[derive(Clone, Debug)]
struct InformationalResponses(Vec<ResponseHead>);

fn preserve_headers(
    headers: &mut http::HeaderMap,
    extensions: &mut http::Extensions,
    ordered: HeaderBlock,
) -> Result<(), crate::header::HeaderConversionError> {
    let compatibility = crate::header::to_http(&ordered)?;
    *headers = compatibility.clone();
    extensions.insert(PreservedHeaders {
        ordered,
        compatibility,
    });
    Ok(())
}

fn ordered_headers(headers: &http::HeaderMap, extensions: &http::Extensions) -> HeaderBlock {
    extensions
        .get::<PreservedHeaders>()
        .filter(|preserved| preserved.compatibility == *headers)
        .map_or_else(
            || crate::header::from_http(headers),
            |preserved| preserved.ordered.clone(),
        )
}

/// Apply mutations made through `HeaderMap` to the preserved block without
/// disturbing unrelated fields. This keeps interleaved duplicates intact when
/// a route rule or body-framing helper changes a different header.
fn synchronize_preserved_headers(headers: &http::HeaderMap, extensions: &mut http::Extensions) {
    let Some(preserved) = extensions.get_mut::<PreservedHeaders>() else {
        return;
    };
    if preserved.compatibility == *headers {
        return;
    }

    preserved.ordered =
        apply_header_map_delta(&preserved.ordered, &preserved.compatibility, headers);
    preserved.compatibility = headers.clone();
}

fn apply_header_map_delta(
    ordered: &HeaderBlock,
    before: &http::HeaderMap,
    after: &http::HeaderMap,
) -> HeaderBlock {
    let mut changed_names = Vec::<http::HeaderName>::new();
    for name in before.keys().chain(after.keys()) {
        if changed_names.iter().any(|known| known == name) {
            continue;
        }
        if !before.get_all(name).iter().eq(after.get_all(name).iter()) {
            changed_names.push(name.clone());
        }
    }
    if changed_names.is_empty() {
        return ordered.clone();
    }

    let mut output = HeaderBlock::new();
    let mut emitted = Vec::<http::HeaderName>::new();
    for field in ordered {
        let Ok(name) = http::HeaderName::from_bytes(field.name()) else {
            output.push(field.clone());
            continue;
        };
        if !changed_names.contains(&name) {
            output.push(field.clone());
            continue;
        }
        if emitted.contains(&name) {
            continue;
        }
        emitted.push(name.clone());
        for value in after.get_all(&name) {
            if let Ok(field) = HeaderField::new(field.name(), value.as_bytes()) {
                output.push(field);
            }
        }
    }

    for name in changed_names {
        if emitted.contains(&name) {
            continue;
        }
        for value in after.get_all(&name) {
            if let Ok(field) = HeaderField::new(name.as_str(), value.as_bytes()) {
                output.push(field);
            }
        }
    }
    output
}

impl RequestBody {
    fn hook_bytes(&self) -> &Bytes {
        match self {
            Self::Buffered(CollectedBody { data: bytes, .. })
            | Self::Streaming {
                captured: bytes, ..
            } => bytes,
        }
    }

    fn apply_modified_body(&mut self, original_hook_body: &Bytes, modified_body: Bytes) {
        if modified_body == *original_hook_body {
            return;
        }

        *self = Self::Buffered(CollectedBody {
            data: modified_body,
            trailers: None,
        });
    }

    fn metadata(&self) -> BodyMetadata {
        match self {
            Self::Buffered(body) => BodyMetadata::complete(body.data.len()),
            Self::Streaming { captured, .. } => BodyMetadata {
                truncated: true,
                total_seen: captured.len(),
            },
        }
    }
}

pub(crate) fn now_millis() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

#[derive(Clone)]
enum CapturedRequest {
    Buffered(ProxiedRequest),
    Streaming {
        method: http::Method,
        uri: http::Uri,
        version: http::Version,
        headers: proxyapi_models::HeaderBlock,
        body: BodyCapture,
        done: Arc<Notify>,
        time: i64,
    },
}

impl CapturedRequest {
    fn buffered(request: ProxiedRequest) -> Self {
        Self::Buffered(request)
    }

    fn streaming(
        parts: &http::request::Parts,
        body: BodyCapture,
        done: Arc<Notify>,
        time: i64,
    ) -> Self {
        Self::Streaming {
            method: parts.method.clone(),
            uri: parts.uri.clone(),
            version: parts.version,
            headers: ordered_headers(&parts.headers, &parts.extensions),
            body,
            done,
            time,
        }
    }

    fn into_proxied_request(self) -> ProxiedRequest {
        match self {
            Self::Buffered(request) => request,
            Self::Streaming {
                method,
                uri,
                version,
                headers,
                body,
                done: _,
                time,
            } => {
                let snapshot = body.snapshot();
                log_truncated_capture("request", &snapshot);
                ProxiedRequest::new_with_body_metadata(
                    method,
                    uri,
                    version,
                    headers,
                    snapshot.bytes,
                    BodyMetadata {
                        truncated: snapshot.truncated,
                        total_seen: snapshot.total_seen,
                    },
                    time,
                )
            }
        }
    }

    async fn into_proxied_request_after_capture(self) -> ProxiedRequest {
        match self {
            Self::Buffered(request) => request,
            Self::Streaming {
                method,
                uri,
                version,
                headers,
                body,
                done,
                time,
            } => {
                done.notified().await;
                let snapshot = body.snapshot();
                log_truncated_capture("request", &snapshot);
                ProxiedRequest::new_with_body_metadata(
                    method,
                    uri,
                    version,
                    headers,
                    snapshot.bytes,
                    BodyMetadata {
                        truncated: snapshot.truncated,
                        total_seen: snapshot.total_seen,
                    },
                    time,
                )
            }
        }
    }

    #[cfg(feature = "scripting")]
    fn request_line(&self) -> (String, String) {
        match self {
            Self::Buffered(request) => (
                request.method().as_str().to_owned(),
                request.uri().to_string(),
            ),
            Self::Streaming { method, uri, .. } => (method.as_str().to_owned(), uri.to_string()),
        }
    }
}

fn log_truncated_capture(kind: &str, snapshot: &BodySnapshot) {
    if snapshot.truncated {
        tracing::warn!(
            "Captured {kind} body truncated at {} bytes after seeing {} bytes; proxied traffic was streamed through unchanged",
            snapshot.bytes.len(),
            snapshot.total_seen
        );
    }
}

fn reconcile_edited_body_headers(headers: &mut http::HeaderMap, body: &Bytes) {
    headers.remove(http::header::TRANSFER_ENCODING);
    headers.remove(http::header::CONTENT_ENCODING);
    match http::HeaderValue::try_from(body.len().to_string()) {
        Ok(length) => {
            headers.insert(http::header::CONTENT_LENGTH, length);
        }
        Err(error) => tracing::warn!("Could not update Content-Length after body edit: {error}"),
    }
}

fn reconcile_edited_ordered_body_headers(headers: &mut HeaderBlock, body: &Bytes) {
    headers.remove(b"transfer-encoding");
    headers.remove(b"content-encoding");
    if let Err(error) = headers.set(b"content-length", body.len().to_string().as_bytes()) {
        tracing::warn!("Could not update Content-Length after body edit: {error}");
    }
}

fn try_send_event(tx: &mpsc::Sender<ProxyEvent>, event: ProxyEvent) {
    match tx.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::warn!("Event channel full, dropping event");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            tracing::debug!("Event channel closed");
        }
    }
}

fn send_request_complete(
    tx: &mpsc::Sender<ProxyEvent>,
    id: u64,
    request: ProxiedRequest,
    response: ProxiedResponse,
    cancelled: bool,
    body_file: Option<Arc<std::fs::File>>,
) {
    try_send_event(
        tx,
        ProxyEvent::RequestComplete {
            id,
            request: Box::new(request),
            response: Box::new(response),
            cancelled,
            body_file,
        },
    );
}

/// Preserve the underlying diagnostic without inventing error categories.
pub(crate) fn proxy_error_headers(error: &impl std::fmt::Display) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    // HTTP forbids line breaks in field values. Keep the original diagnostic
    // in the log when it cannot be sent verbatim as a header.
    if let Ok(value) = http::HeaderValue::from_str(&error.to_string()) {
        headers.insert("x-proxelar-proxy-error", value);
    }
    headers
}

/// Build response parts exactly as given. Responses the user chose (route
/// rules, Lua short-circuits and blocked interceptions) use these directly, so
/// a mocked error looks like the origin's.
fn response_parts(
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
) -> (http::response::Parts, Bytes) {
    let mut builder = Response::builder().status(status);
    if let Some(response_headers) = builder.headers_mut() {
        *response_headers = headers;
    }

    builder
        .body(body)
        .expect("synthetic response components should be valid")
        .into_parts()
}

/// Build the parts of a response the proxy generates itself. An error status
/// is marked with `x-proxelar-proxy-error`.
fn synthetic_response_parts(
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
) -> (http::response::Parts, Bytes) {
    let (mut parts, body) = response_parts(status, headers, body);
    // Clients need to distinguish a proxy failure from the same status
    // returned by the origin. Preserve an underlying diagnostic supplied by
    // the caller, using the status text when there is none.
    if status.is_client_error() || status.is_server_error() {
        parts
            .headers
            .entry("x-proxelar-proxy-error")
            .or_insert_with(|| {
                http::HeaderValue::from_str(status.canonical_reason().unwrap_or(status.as_str()))
                    .expect("HTTP status text is a valid header value")
            });
    }
    (parts, body)
}

/// Build a protocol-level synthetic response without capture side effects.
///
/// Used as the default [`crate::HttpHandler::synthetic_protocol_response`].
pub(crate) fn pure_synthetic_protocol_response(
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
) -> ProxyResponse {
    let (parts, body) = synthetic_response_parts(status, headers, body);
    response_to_protocol(Response::from_parts(parts, body::full(body)))
}

struct HookedResponse {
    parts: http::response::Parts,
    body: HookedResponseBody,
}

enum HookedResponseBody {
    Original(Bytes),
    #[cfg(feature = "scripting")]
    Replaced(Bytes),
}

impl HookedResponseBody {
    fn is_original(&self) -> bool {
        matches!(self, Self::Original(_))
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Self::Original(bytes) => bytes,
            #[cfg(feature = "scripting")]
            Self::Replaced(bytes) => bytes,
        }
    }
}

/// Collect body bytes for byte-editing features, up to the configured limit.
///
/// When the body exceeds the limit, returns a reconstructed streaming body that
/// first replays already-read bytes, then continues the original body.
async fn collect_body(
    mut body: ProxyBody,
    limit: Option<usize>,
    kind: &'static str,
) -> BodyCollection {
    let mut buffer = BytesMut::new();
    let mut trailers = None;

    while let Some(frame) = body.next().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => {
                tracing::warn!("Failed to collect {kind} body: {e}");
                return failed_body_collection(buffer.freeze(), trailers, e);
            }
        };

        let data = match frame {
            BodyFrame::Data(data) if trailers.is_none() => data,
            BodyFrame::Data(_) => {
                return failed_body_collection(
                    buffer.freeze(),
                    trailers,
                    ProtocolError::new(
                        ErrorKind::ProtocolViolation,
                        "body data received after trailers",
                    ),
                );
            }
            BodyFrame::Trailers(headers) if trailers.is_none() => {
                trailers = Some(headers);
                continue;
            }
            BodyFrame::Trailers(_) => {
                return failed_body_collection(
                    buffer.freeze(),
                    trailers,
                    ProtocolError::new(
                        ErrorKind::ProtocolViolation,
                        "body contains more than one trailer block",
                    ),
                );
            }
        };

        let Some(limit) = limit else {
            buffer.extend_from_slice(&data);
            continue;
        };

        if buffer.len().saturating_add(data.len()) > limit {
            tracing::warn!(
                "{kind} body exceeded editable limit of {limit} bytes; streaming through without body editing"
            );
            let keep = limit.saturating_sub(buffer.len()).min(data.len());
            if keep > 0 {
                buffer.extend_from_slice(&data[..keep]);
            }
            let captured = buffer.freeze();
            let overflow = data.slice(keep..);
            return BodyCollection::Exceeded {
                body: body::prefix(
                    [BodyFrame::Data(captured.clone()), BodyFrame::Data(overflow)],
                    body,
                ),
                captured,
            };
        }

        buffer.extend_from_slice(&data);
    }

    BodyCollection::Complete(CollectedBody {
        data: buffer.freeze(),
        trailers,
    })
}

fn failed_body_collection(
    captured: Bytes,
    trailers: Option<HeaderBlock>,
    error: ProtocolError,
) -> BodyCollection {
    let mut frames = Vec::with_capacity(3);
    if !captured.is_empty() {
        frames.push(Ok(BodyFrame::Data(captured.clone())));
    }
    if let Some(trailers) = trailers {
        frames.push(Ok(BodyFrame::Trailers(trailers)));
    }
    frames.push(Err(error));
    BodyCollection::Failed {
        captured,
        body: ProxyBody::from_frames(frames),
    }
}

/// Default handler that captures request/response pairs and emits [`ProxyEvent`]s.
///
/// Cloning copies configuration and starts with no pending request.
///
/// When the `scripting` feature is enabled and a script engine is attached,
/// Lua `on_request` / `on_response` hooks are called for every request/response.
pub struct CapturingHandler {
    event_tx: mpsc::Sender<ProxyEvent>,
    captured_request: Option<CapturedRequest>,
    /// ID assigned at the start of `handle_request` so that related events
    /// share the same ID and the UI can correlate them.
    pending_id: Option<u64>,
    intercept: Option<Arc<InterceptConfig>>,
    body_capture_limit: Option<usize>,
    body_capture_directory: Option<std::path::PathBuf>,
    capture_completion: Option<body::CaptureCompletion>,
    route_rules: Option<Arc<crate::rules::RouteRules>>,
    #[cfg(feature = "scripting")]
    script_engine: Option<Arc<crate::scripting::ScriptEngine>>,
}

impl Clone for CapturingHandler {
    fn clone(&self) -> Self {
        // Proxy transports clone a handler for each new exchange. Copying an
        // active ID would let either clone cancel or complete the other's flow.
        Self {
            event_tx: self.event_tx.clone(),
            captured_request: None,
            pending_id: None,
            intercept: self.intercept.clone(),
            body_capture_limit: self.body_capture_limit,
            body_capture_directory: self.body_capture_directory.clone(),
            capture_completion: self.capture_completion.clone(),
            route_rules: self.route_rules.clone(),
            #[cfg(feature = "scripting")]
            script_engine: self.script_engine.clone(),
        }
    }
}

impl Drop for CapturingHandler {
    fn drop(&mut self) {
        let Some(id) = self.pending_id.take() else {
            return;
        };
        if let Some(intercept) = &self.intercept {
            // A reset while an interactive decision is pending must release its sender.
            let _ = intercept.resolve(
                id,
                InterceptDecision::Block {
                    status: 503,
                    body: Bytes::new(),
                },
            );
        }
        let Some(request) = self.take_captured_request() else {
            return;
        };
        // Reached when the exchange is dropped before a response took ownership
        // of the request: a client cancel (an HTTP/2 RST_STREAM drops the service
        // future even while it awaits the origin's headers) or an error path that
        // returns without a response. Normal response and WebSocket paths take
        // the request out first, so they never get here. The placeholder
        // response is for event consumers, not a status received from the origin.
        let headers = proxy_error_headers(&"exchange ended before response headers");
        let response = ProxiedResponse::new_with_body_metadata(
            http::StatusCode::BAD_GATEWAY,
            request.version(),
            crate::header::from_http(&headers),
            Bytes::new(),
            BodyMetadata {
                truncated: true,
                total_seen: 0,
            },
            now_millis(),
        );
        send_request_complete(&self.event_tx, id, request, response, true, None);
    }
}

impl std::fmt::Debug for CapturingHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturingHandler")
            .field("event_tx", &self.event_tx)
            .field("captured_request", &self.captured_request.is_some())
            .field("pending_id", &self.pending_id)
            .field("body_capture_limit", &self.body_capture_limit)
            .finish_non_exhaustive()
    }
}

impl CapturingHandler {
    /// Create a new handler that sends events to the given channel.
    #[must_use]
    pub fn new(event_tx: mpsc::Sender<ProxyEvent>) -> Self {
        Self {
            event_tx,
            captured_request: None,
            pending_id: None,
            intercept: None,
            body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
            body_capture_directory: None,
            capture_completion: None,
            route_rules: None,
            #[cfg(feature = "scripting")]
            script_engine: None,
        }
    }

    /// Set the maximum body bytes buffered for capture and byte-editing paths.
    ///
    /// `None` means unlimited capture. `Some(limit)` streams bodies above the
    /// limit through unchanged and captures only up to the configured limit.
    #[must_use]
    pub fn with_body_capture_limit(mut self, limit: Option<usize>) -> Self {
        self.body_capture_limit = limit;
        self
    }

    /// Capture response bodies in anonymous files created in this directory.
    ///
    /// Disk capture streams responses with bounded buffers and keeps request
    /// and Lua editing previews within 64 KiB. The configured body limit bounds
    /// the complete file. Completion events contain an empty response preview
    /// and a file handle only when capture finishes within that limit.
    #[must_use]
    pub fn with_body_capture_directory(mut self, directory: Option<std::path::PathBuf>) -> Self {
        self.body_capture_directory = directory;
        self
    }

    /// Finish disk captures whose client disconnected early.
    ///
    /// Off (`None`) by default: a client that stops reading ends the origin
    /// transfer and its partial capture is discarded. See
    /// [`CaptureCompletion`](body::CaptureCompletion). Has no effect without
    /// [`CapturingHandler::with_body_capture_directory`].
    #[must_use]
    pub fn with_capture_completion(mut self, completion: Option<body::CaptureCompletion>) -> Self {
        self.capture_completion = completion;
        self
    }

    fn preview_limit(&self) -> Option<usize> {
        if self.body_capture_directory.is_some() {
            Some(
                self.body_capture_limit
                    .unwrap_or(usize::MAX)
                    .min(body::CAPTURE_BUFFER_SIZE),
            )
        } else {
            self.body_capture_limit
        }
    }

    /// Attach an intercept controller for interactive request/response editing.
    #[must_use]
    pub fn with_intercept(mut self, cfg: Arc<InterceptConfig>) -> Self {
        self.intercept = Some(cfg);
        self
    }

    /// Attach declarative request routing rules.
    #[must_use]
    pub fn with_route_rules(mut self, rules: Arc<crate::rules::RouteRules>) -> Self {
        self.route_rules = Some(rules);
        self
    }

    /// Attach a Lua script engine for request/response transformation.
    #[cfg(feature = "scripting")]
    #[must_use]
    pub fn with_script_engine(mut self, engine: Arc<crate::scripting::ScriptEngine>) -> Self {
        self.script_engine = Some(engine);
        self
    }

    pub(crate) fn take_captured_request(&mut self) -> Option<ProxiedRequest> {
        self.take_captured_request_state()
            .map(CapturedRequest::into_proxied_request)
    }

    fn take_captured_request_state(&mut self) -> Option<CapturedRequest> {
        self.captured_request.take()
    }

    fn should_buffer_response(&self) -> bool {
        #[cfg(feature = "scripting")]
        {
            self.script_engine.is_some()
        }

        #[cfg(not(feature = "scripting"))]
        {
            false
        }
    }

    fn should_buffer_request(&self) -> bool {
        self.intercept.as_ref().is_some_and(|cfg| cfg.is_enabled()) || self.should_buffer_response()
    }

    /// Take the pending flow ID so the WS path can claim it before response
    /// completion would use it.
    pub(crate) fn take_pending_id(&mut self) -> Option<u64> {
        self.pending_id.take()
    }

    /// Clone the event sender for use in long-lived spawned tasks (e.g. WS frame pump).
    pub(crate) fn event_tx_clone(&self) -> mpsc::Sender<ProxyEvent> {
        self.event_tx.clone()
    }

    #[cfg(feature = "scripting")]
    pub(crate) fn script_engine_clone(&self) -> Option<Arc<crate::scripting::ScriptEngine>> {
        self.script_engine.clone()
    }

    /// Run intercept logic for a replayed request and return it ready to forward.
    ///
    /// Unlike [`HttpHandler::handle_request`], this takes an already-captured
    /// [`ProxiedRequest`] so no body collection is needed. Returns `None` if the
    /// request was blocked or the intercept timed out.
    pub(crate) async fn handle_replayed_request(
        &mut self,
        req: ProxiedRequest,
    ) -> Option<ProxyRequest> {
        let id = next_id();
        self.pending_id = Some(id);

        let mut method = req.method().clone();
        let mut uri = req.uri().clone();
        let version = req.version();
        let mut headers = req.headers().clone();
        let mut body_bytes = req.body().clone();
        // The flow this replay creates stays linked to the one it came from.
        let replay_of = req.replay_of();

        self.captured_request = Some(CapturedRequest::buffered(
            ProxiedRequest::new(
                method.clone(),
                uri.clone(),
                version,
                headers.clone(),
                body_bytes.clone(),
                now_millis(),
            )
            .with_replay_of(replay_of),
        ));

        if let Some(ref cfg) = self.intercept {
            if cfg.is_enabled() {
                let snapshot = self
                    .captured_request
                    .clone()
                    .unwrap()
                    .into_proxied_request();
                match cfg.intercept(id, snapshot, &self.event_tx).await {
                    Ok(InterceptDecision::Forward) => {}
                    Ok(InterceptDecision::Modified {
                        method: m,
                        uri: u,
                        headers: h,
                        body: b,
                    }) => {
                        if let Ok(m) = m.parse() {
                            method = m;
                        }
                        if let Ok(u) = u.parse() {
                            uri = u;
                        }
                        headers = h;
                        if b != body_bytes {
                            reconcile_edited_ordered_body_headers(&mut headers, &b);
                        }
                        body_bytes = b;
                        self.captured_request = Some(CapturedRequest::buffered(
                            ProxiedRequest::new(
                                method.clone(),
                                uri.clone(),
                                version,
                                headers.clone(),
                                body_bytes.clone(),
                                now_millis(),
                            )
                            .with_replay_of(replay_of),
                        ));
                    }
                    Ok(InterceptDecision::Respond {
                        status,
                        headers,
                        body,
                    }) => {
                        self.intercepted_response(
                            status,
                            headers,
                            body::full(body.clone()),
                            Some(body),
                        );
                        return None;
                    }
                    Ok(InterceptDecision::RespondStream {
                        status,
                        headers,
                        body,
                    }) => {
                        let mut response = self
                            .intercepted_response(status, headers, body, None)
                            .into_body();
                        while let Some(frame) = response.next().await {
                            if frame.is_err() {
                                break;
                            }
                        }
                        return None;
                    }
                    Ok(InterceptDecision::Block { status, body }) => {
                        let status_code = http::StatusCode::from_u16(status)
                            .unwrap_or(http::StatusCode::BAD_GATEWAY);
                        let (parts, _) = Response::<()>::builder()
                            .status(status_code)
                            .body(())
                            .unwrap()
                            .into_parts();
                        self.emit_captured_response(parts, body);
                        return None;
                    }
                    _ => {
                        tracing::warn!("Intercept timed out for replay id={id}");
                        return None;
                    }
                }
            }
        }

        Some(ProxyRequest::new(
            RequestHead::new(method, uri, version, headers),
            body::full(body_bytes),
        ))
    }

    pub(crate) fn send_event(&self, event: ProxyEvent) {
        try_send_event(&self.event_tx, event);
    }

    pub(crate) fn synthetic_response(
        &mut self,
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    ) -> Response<ProxyBody> {
        let (parts, body) = synthetic_response_parts(status, headers, body);
        self.emit_response_snapshot(&parts, body.clone());
        Response::from_parts(parts, body::full(body))
    }

    /// Like [`Self::synthetic_response`], for a response the user chose: a
    /// route rule or a blocked interception. It is not marked as a proxy error.
    fn deliberate_response(
        &mut self,
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    ) -> Response<ProxyBody> {
        let (parts, body) = response_parts(status, headers, body);
        self.emit_response_snapshot(&parts, body.clone());
        Response::from_parts(parts, body::full(body))
    }

    pub(crate) fn synthetic_protocol_response(
        &mut self,
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    ) -> ProxyResponse {
        response_to_protocol(self.synthetic_response(status, headers, body))
    }

    #[cfg(feature = "scripting")]
    fn synthetic_ordered_response(
        &mut self,
        status: http::StatusCode,
        headers: HeaderBlock,
        body: Bytes,
    ) -> Result<Response<ProxyBody>, crate::header::HeaderConversionError> {
        let (mut parts, body) = response_parts(status, http::HeaderMap::new(), body);
        preserve_headers(&mut parts.headers, &mut parts.extensions, headers)?;
        self.emit_response_snapshot(&parts, body.clone());
        Ok(Response::from_parts(parts, body::full(body)))
    }

    fn intercepted_response(
        &mut self,
        status: u16,
        headers: HeaderBlock,
        body: ProxyBody,
        captured: Option<Bytes>,
    ) -> Response<ProxyBody> {
        // A 1xx status cannot end an exchange: clients would keep waiting for
        // the final response, or treat 101 as a protocol switch.
        let Some(status) = http::StatusCode::from_u16(status)
            .ok()
            .filter(|status| !status.is_informational())
        else {
            tracing::warn!(status, "Invalid intercepted response status");
            return self.synthetic_response(
                http::StatusCode::BAD_GATEWAY,
                http::HeaderMap::new(),
                Bytes::from_static(b"Invalid intercepted response status"),
            );
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        let (mut parts, body) = response.into_parts();
        if let Err(error) = preserve_headers(&mut parts.headers, &mut parts.extensions, headers) {
            tracing::warn!(%error, "Invalid intercepted response headers");
            return self.synthetic_response(
                http::StatusCode::BAD_GATEWAY,
                proxy_error_headers(&error),
                Bytes::from_static(b"Invalid intercepted response headers"),
            );
        }
        if let Some(bytes) = captured {
            self.emit_response_snapshot(&parts, bytes);
            Response::from_parts(parts, body)
        } else {
            // The supplied stream may already be backed by a recorded file.
            // Count delivered bytes and cancellation without buffering or
            // spooling that response a second time. Omitted preview is expected.
            self.stream_response_with_capture(parts, body, BodyCapture::new(Some(0)), false)
        }
    }

    pub(crate) fn emit_synthetic_completion(
        &mut self,
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    ) {
        let (parts, body) = synthetic_response_parts(status, headers, body);
        self.emit_response_snapshot(&parts, body);
    }

    pub(crate) async fn handle_upstream_response(
        &mut self,
        res: Response<ProxyBody>,
    ) -> Response<ProxyBody> {
        let (parts, body) = res.into_parts();
        if !self.should_buffer_response() {
            return self.stream_response(parts, body).await;
        }

        match collect_body(body, self.preview_limit(), "response").await {
            BodyCollection::Complete(collected) if self.body_capture_directory.is_some() => {
                let hooked = self.apply_response_hook_to_snapshot(parts, collected.data);
                let preserve_trailers = hooked.body.is_original();
                let HookedResponse { parts, body } = hooked;
                let body = if preserve_trailers {
                    body::collected(CollectedBody {
                        data: body.into_bytes(),
                        trailers: collected.trailers,
                    })
                } else {
                    body::full(body.into_bytes())
                };
                self.stream_response(parts, body).await
            }
            BodyCollection::Complete(body) => self.finish_buffered_response(parts, body),
            BodyCollection::Exceeded { captured, body } => {
                self.finish_limited_response(parts, captured, body).await
            }
            BodyCollection::Failed { body, .. } => self.stream_response(parts, body).await,
        }
    }

    pub(crate) async fn record_upstream_response(&mut self, res: Response<ProxyBody>) {
        if self.body_capture_directory.is_some() || self.body_capture_limit.is_some() {
            // Replay has no downstream reader, but must use the same bounded
            // capture path to count the full response even when its preview
            // is limited or its body is stored on disk.
            let mut body = self.handle_upstream_response(res).await.into_body();
            while let Some(frame) = body.next().await {
                if frame.is_err() {
                    break;
                }
            }
            return;
        }
        let (parts, body) = res.into_parts();
        match collect_body(body, self.body_capture_limit, "response").await {
            BodyCollection::Complete(body) => self.emit_captured_response(parts, body.data),
            BodyCollection::Exceeded { captured, .. } => {
                self.emit_captured_response(parts, captured);
            }
            BodyCollection::Failed { captured, .. } => {
                self.emit_captured_response(parts, captured);
            }
        }
    }

    pub(crate) async fn record_protocol_response(
        &mut self,
        response: ProxyResponse,
    ) -> Result<(), crate::header::HeaderConversionError> {
        self.record_upstream_response(response_from_protocol(response)?)
            .await;
        Ok(())
    }

    fn finish_buffered_response(
        &mut self,
        parts: http::response::Parts,
        collected: CollectedBody,
    ) -> Response<ProxyBody> {
        let hooked = self.apply_response_hook_to_snapshot(parts, collected.data);
        let preserve_trailers = hooked.body.is_original();
        let HookedResponse { parts, body } = hooked;
        let body_bytes = body.into_bytes();
        self.emit_response_snapshot(&parts, body_bytes.clone());

        let body = if preserve_trailers {
            body::collected(CollectedBody {
                data: body_bytes,
                trailers: collected.trailers,
            })
        } else {
            body::full(body_bytes)
        };
        Response::from_parts(parts, body)
    }

    async fn finish_limited_response(
        &mut self,
        parts: http::response::Parts,
        captured: Bytes,
        body: ProxyBody,
    ) -> Response<ProxyBody> {
        let hooked = self.apply_response_hook_to_snapshot(parts, captured);
        if hooked.body.is_original() {
            self.stream_response(hooked.parts, body).await
        } else {
            let HookedResponse { parts, body } = hooked;
            let body_bytes = body.into_bytes();
            if self.body_capture_directory.is_some() {
                return self.stream_response(parts, body::full(body_bytes)).await;
            }
            self.emit_response_snapshot(&parts, body_bytes.clone());
            Response::from_parts(parts, body::full(body_bytes))
        }
    }

    fn emit_captured_response(&mut self, parts: http::response::Parts, body_bytes: Bytes) {
        let hooked = self.apply_response_hook_to_snapshot(parts, body_bytes);
        let HookedResponse { parts, body } = hooked;
        self.emit_response_snapshot(&parts, body.into_bytes());
    }

    async fn stream_response(
        &mut self,
        parts: http::response::Parts,
        body: ProxyBody,
    ) -> Response<ProxyBody> {
        // File creation can await the blocking pool. Keep request ownership on
        // the handler until then so cancellation still emits its completion.
        let response_capture = match &self.body_capture_directory {
            Some(directory) => BodyCapture::on_disk(self.body_capture_limit, directory)
                .await
                .with_completion(self.capture_completion.clone()),
            None => BodyCapture::new(self.body_capture_limit),
        };
        self.stream_response_with_capture(parts, body, response_capture, true)
    }

    fn stream_response_with_capture(
        &mut self,
        parts: http::response::Parts,
        body: ProxyBody,
        response_capture: BodyCapture,
        log_truncation: bool,
    ) -> Response<ProxyBody> {
        let status = parts.status;
        let version = parts.version;
        let headers = ordered_headers(&parts.headers, &parts.extensions);
        let request = self.take_captured_request_state();
        let id = self.pending_id.take().unwrap_or_else(next_id);
        let event_tx = self.event_tx_clone();
        let response_capture_for_body = response_capture.clone();
        let method = match &request {
            Some(CapturedRequest::Buffered(request)) => request.method(),
            Some(CapturedRequest::Streaming { method, .. }) => method,
            None => &http::Method::GET,
        };
        // Serializers can finish HEAD and bodyless statuses without polling
        // their body. Carry the same framing into capture's completion check.
        let body = if proxelar_proto::response_body_is_forbidden(method, status) {
            body.with_exact_length(0).with_trailer_hint(false)
        } else {
            body
        };

        let body = body::capture(body, response_capture, move || {
            let Some(request) = request else {
                return;
            };

            let response_snapshot = response_capture_for_body.snapshot();
            if log_truncation && response_snapshot.file.is_none() {
                log_truncated_capture("response", &response_snapshot);
            }
            let response = ProxiedResponse::new_with_body_metadata(
                status,
                version,
                headers,
                response_snapshot.bytes,
                BodyMetadata {
                    truncated: response_snapshot.truncated,
                    total_seen: response_snapshot.total_seen,
                },
                now_millis(),
            );

            match request {
                CapturedRequest::Buffered(request) => {
                    send_request_complete(
                        &event_tx,
                        id,
                        request,
                        response,
                        response_snapshot.cancelled,
                        response_snapshot.file,
                    );
                }
                request => {
                    tokio::spawn(async move {
                        let request = request.into_proxied_request_after_capture().await;
                        send_request_complete(
                            &event_tx,
                            id,
                            request,
                            response,
                            response_snapshot.cancelled,
                            response_snapshot.file,
                        );
                    });
                }
            }
        });

        Response::from_parts(parts, body)
    }

    #[cfg(feature = "scripting")]
    fn apply_response_hook_to_snapshot(
        &self,
        mut parts: http::response::Parts,
        captured_body: Bytes,
    ) -> HookedResponse {
        if let Some(ref engine) = self.script_engine {
            let (req_method, req_url) = self
                .captured_request
                .as_ref()
                .map(CapturedRequest::request_line)
                .unwrap_or_default();

            // Decompress for the script if the body uses a codec we support;
            // the script always works on plaintext (Bytes clones are cheap).
            let decoded = crate::encoding::decode_for_hook(&parts.headers, &captured_body);
            let decoded_headers = decoded.as_ref().map(|_| parts.headers.clone());
            let hook_body = decoded.clone().unwrap_or_else(|| captured_body.clone());

            match engine.on_response(
                &req_method,
                &req_url,
                parts.status.as_u16(),
                &ordered_headers(&parts.headers, &parts.extensions),
                &hook_body,
            ) {
                Ok(crate::scripting::ScriptResponseAction::Modified {
                    status,
                    headers,
                    body,
                }) => {
                    if let Err(error) =
                        preserve_headers(&mut parts.headers, &mut parts.extensions, headers)
                    {
                        tracing::warn!(
                            "Lua on_response produced headers unsupported by the temporary Hyper adapter (passing through): {error}"
                        );
                        return HookedResponse {
                            parts,
                            body: HookedResponseBody::Original(captured_body),
                        };
                    }
                    if let Ok(s) = http::StatusCode::from_u16(status) {
                        parts.status = s;
                    }
                    if body == hook_body {
                        if decoded_headers.as_ref().is_some_and(|headers| {
                            !crate::encoding::can_reuse_wire_body(headers, &parts.headers)
                        }) {
                            let wire = crate::encoding::encode_from_hook(&mut parts.headers, body);
                            synchronize_preserved_headers(&parts.headers, &mut parts.extensions);
                            return HookedResponse {
                                parts,
                                body: HookedResponseBody::Replaced(wire),
                            };
                        }

                        // Unchanged and the wire encoding still matches: keep
                        // the original bytes to avoid needless recompression.
                        return HookedResponse {
                            parts,
                            body: HookedResponseBody::Original(captured_body),
                        };
                    }
                    // Re-encode the script's plaintext back to the wire encoding
                    // (only when we decoded it in the first place).
                    let wire = if decoded.is_some() {
                        let wire = crate::encoding::encode_from_hook(&mut parts.headers, body);
                        synchronize_preserved_headers(&parts.headers, &mut parts.extensions);
                        wire
                    } else {
                        body
                    };
                    return HookedResponse {
                        parts,
                        body: HookedResponseBody::Replaced(wire),
                    };
                }
                Ok(crate::scripting::ScriptResponseAction::PassThrough) => {}
                Err(e) => {
                    tracing::warn!("Lua on_response error (passing through): {e}");
                }
            }
        }

        HookedResponse {
            parts,
            body: HookedResponseBody::Original(captured_body),
        }
    }

    #[cfg(not(feature = "scripting"))]
    fn apply_response_hook_to_snapshot(
        &self,
        parts: http::response::Parts,
        captured_body: Bytes,
    ) -> HookedResponse {
        HookedResponse {
            parts,
            body: HookedResponseBody::Original(captured_body),
        }
    }

    pub(crate) fn emit_response_snapshot(&mut self, parts: &http::response::Parts, body: Bytes) {
        let proxied_response = ProxiedResponse::new(
            parts.status,
            parts.version,
            ordered_headers(&parts.headers, &parts.extensions),
            body,
            now_millis(),
        );

        if let Some(request) = self.take_captured_request() {
            // Use the ID assigned at the start of handle_request (intercept flow)
            // so that RequestIntercepted and RequestComplete share the same ID.
            // Fall back to next_id() for the normal (non-intercept) path.
            let id = self.pending_id.take().unwrap_or_else(next_id);
            let event = ProxyEvent::RequestComplete {
                id,
                request: Box::new(request),
                response: Box::new(proxied_response),
                cancelled: false,
                body_file: None,
            };
            self.send_event(event);
        }
    }

    fn forward_request_from_body(
        &mut self,
        parts: http::request::Parts,
        request_body: RequestBody,
    ) -> Request<ProxyBody> {
        match request_body {
            RequestBody::Buffered(body) => {
                self.captured_request = Some(CapturedRequest::buffered(ProxiedRequest::new(
                    parts.method.clone(),
                    parts.uri.clone(),
                    parts.version,
                    ordered_headers(&parts.headers, &parts.extensions),
                    body.data.clone(),
                    now_millis(),
                )));
                Request::from_parts(parts, body::collected(body))
            }
            RequestBody::Streaming { captured, body } => {
                let capture = BodyCapture::new(self.preview_limit());
                let done = Arc::new(Notify::new());
                self.captured_request = Some(CapturedRequest::streaming(
                    &parts,
                    capture.clone(),
                    Arc::clone(&done),
                    now_millis(),
                ));
                debug_assert!(captured.len() <= self.preview_limit().unwrap_or(usize::MAX));
                Request::from_parts(
                    parts,
                    body::capture(body, capture, move || done.notify_one()),
                )
            }
        }
    }
}

enum RuleResponseBody {
    Full(Bytes),
    Stream(ProxyBody),
}

impl CapturingHandler {
    async fn handle_compat_request(&mut self, req: Request<ProxyBody>) -> CompatRequestOrResponse {
        // Assign a stable ID at request start so that RequestIntercepted and
        // RequestComplete events for the same flow share the same ID.
        let id = next_id();
        self.pending_id = Some(id);

        let (mut parts, incoming) = req.into_parts();
        if let Some(rules) = &self.route_rules {
            let outcome = rules
                .apply(&parts.method, &mut parts.uri, &mut parts.headers)
                .await;
            synchronize_preserved_headers(&parts.headers, &mut parts.extensions);
            let response = match outcome {
                Ok(crate::rules::RuleOutcome::Forward) => None,
                Ok(crate::rules::RuleOutcome::Respond {
                    status,
                    headers,
                    body,
                }) => Some((status, headers, RuleResponseBody::Full(body))),
                Ok(crate::rules::RuleOutcome::RespondStream {
                    status,
                    headers,
                    body,
                }) => Some((status, headers, RuleResponseBody::Stream(body))),
                Err(error) => {
                    tracing::warn!("Route rule error (passing through): {error}");
                    None
                }
            };
            if let Some((status, headers, response_body)) = response {
                let (captured, metadata) =
                    match collect_body(incoming, self.preview_limit(), "request").await {
                        BodyCollection::Complete(body) => {
                            let metadata = BodyMetadata::complete(body.data.len());
                            (body.data, metadata)
                        }
                        BodyCollection::Exceeded { captured, .. } => {
                            let metadata = BodyMetadata {
                                truncated: true,
                                total_seen: captured.len(),
                            };
                            (captured, metadata)
                        }
                        BodyCollection::Failed { captured, .. } => {
                            let metadata = BodyMetadata {
                                truncated: true,
                                total_seen: captured.len(),
                            };
                            (captured, metadata)
                        }
                    };
                self.captured_request = Some(CapturedRequest::buffered(
                    ProxiedRequest::new_with_body_metadata(
                        parts.method,
                        parts.uri,
                        parts.version,
                        ordered_headers(&parts.headers, &parts.extensions),
                        captured,
                        metadata,
                        now_millis(),
                    ),
                ));
                let response = match response_body {
                    RuleResponseBody::Full(bytes) => {
                        self.deliberate_response(status, headers, bytes)
                    }
                    RuleResponseBody::Stream(body) => {
                        // Capture mapped files like upstream bodies: the
                        // preview honours the capture limit and disk capture,
                        // and the client still reads the file as it streams.
                        let (parts, _) = response_parts(status, headers, Bytes::new());
                        self.stream_response(parts, body).await
                    }
                };
                return CompatRequestOrResponse::Response(response);
            }
        }
        if !self.should_buffer_request() {
            let capture = BodyCapture::new(self.preview_limit());
            let done = Arc::new(Notify::new());
            self.captured_request = Some(CapturedRequest::streaming(
                &parts,
                capture.clone(),
                Arc::clone(&done),
                now_millis(),
            ));
            let req = Request::from_parts(
                parts,
                body::capture(incoming, capture, move || done.notify_one()),
            );
            return CompatRequestOrResponse::Request(req);
        }

        let mut request_body = match collect_body(incoming, self.preview_limit(), "request").await {
            BodyCollection::Complete(body) => RequestBody::Buffered(body),
            BodyCollection::Exceeded { captured, body } => {
                RequestBody::Streaming { captured, body }
            }
            BodyCollection::Failed { captured, .. } => {
                // Forwarding a truncated declared body leaves the origin waiting
                // for bytes the client can no longer send, retaining both sockets.
                let metadata = BodyMetadata {
                    truncated: true,
                    total_seen: captured.len(),
                };
                self.captured_request = Some(CapturedRequest::buffered(
                    ProxiedRequest::new_with_body_metadata(
                        parts.method,
                        parts.uri,
                        parts.version,
                        ordered_headers(&parts.headers, &parts.extensions),
                        captured,
                        metadata,
                        now_millis(),
                    ),
                ));
                return CompatRequestOrResponse::Response(self.synthetic_response(
                    http::StatusCode::BAD_REQUEST,
                    http::HeaderMap::new(),
                    Bytes::from_static(b"Incomplete request body"),
                ));
            }
        };

        // Run Lua on_request hook (if scripting is enabled and a script is loaded).
        // This runs synchronously with the complete body or the capped snapshot.
        #[cfg(feature = "scripting")]
        if let Some(ref engine) = self.script_engine {
            let raw = request_body.hook_bytes().clone();
            // Decompress for the script if the body uses a codec we support.
            let decoded = crate::encoding::decode_for_hook(&parts.headers, &raw);
            let decoded_headers = decoded.as_ref().map(|_| parts.headers.clone());
            let hook_body = decoded.clone().unwrap_or_else(|| raw.clone());
            match engine.on_request(
                parts.method.as_str(),
                &parts.uri.to_string(),
                &ordered_headers(&parts.headers, &parts.extensions),
                &hook_body,
            ) {
                Ok(crate::scripting::ScriptRequestAction::Forward {
                    method,
                    url,
                    headers,
                    body,
                }) => {
                    match preserve_headers(
                        &mut parts.headers,
                        &mut parts.extensions,
                        headers,
                    ) {
                        Ok(()) => {
                            if let Ok(m) = method.parse() {
                                parts.method = m;
                            }
                            if let Ok(u) = url.parse() {
                                parts.uri = u;
                            }
                            // Re-encode the script's plaintext back to the wire encoding
                            // (only when we decoded it in the first place).
                            let wire = if body == hook_body {
                                if decoded_headers.as_ref().is_some_and(|headers| {
                                    !crate::encoding::can_reuse_wire_body(headers, &parts.headers)
                                }) {
                                    let wire = crate::encoding::encode_from_hook(
                                        &mut parts.headers,
                                        body,
                                    );
                                    synchronize_preserved_headers(
                                        &parts.headers,
                                        &mut parts.extensions,
                                    );
                                    wire
                                } else {
                                    raw.clone()
                                }
                            } else if decoded.is_some() {
                                let wire = crate::encoding::encode_from_hook(
                                    &mut parts.headers,
                                    body,
                                );
                                synchronize_preserved_headers(
                                    &parts.headers,
                                    &mut parts.extensions,
                                );
                                wire
                            } else {
                                body
                            };
                            if decoded.is_none() && wire != raw {
                                reconcile_edited_body_headers(&mut parts.headers, &wire);
                                synchronize_preserved_headers(
                                    &parts.headers,
                                    &mut parts.extensions,
                                );
                            }
                            request_body.apply_modified_body(&raw, wire);
                        }
                        Err(error) => tracing::warn!(
                            "Lua on_request produced headers unsupported by the temporary Hyper adapter (passing through): {error}"
                        ),
                    }
                }
                Ok(crate::scripting::ScriptRequestAction::ShortCircuit {
                    status,
                    headers,
                    body,
                }) => {
                    // Capture the original request before short-circuiting
                    let proxied_request = ProxiedRequest::new_with_body_metadata(
                        parts.method.clone(),
                        parts.uri.clone(),
                        parts.version,
                        ordered_headers(&parts.headers, &parts.extensions),
                        request_body.hook_bytes().clone(),
                        request_body.metadata(),
                        now_millis(),
                    );
                    self.captured_request = Some(CapturedRequest::buffered(proxied_request));

                    let status_code = http::StatusCode::from_u16(status)
                        .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
                    match self.synthetic_ordered_response(status_code, headers, body) {
                        Ok(response) => return CompatRequestOrResponse::Response(response),
                        Err(error) => tracing::warn!(
                            "Lua short-circuit produced headers unsupported by the temporary Hyper adapter (passing through): {error}"
                        ),
                    }
                }
                Ok(crate::scripting::ScriptRequestAction::PassThrough) => {}
                Err(e) => {
                    tracing::warn!("Lua on_request error (passing through): {e}");
                }
            }
        }

        // Intercept mode: pause the request and wait for a UI decision.
        if let Some(ref cfg) = self.intercept {
            if cfg.is_enabled() {
                let snapshot = ProxiedRequest::new_with_body_metadata(
                    parts.method.clone(),
                    parts.uri.clone(),
                    parts.version,
                    ordered_headers(&parts.headers, &parts.extensions),
                    request_body.hook_bytes().clone(),
                    request_body.metadata(),
                    now_millis(),
                );
                self.captured_request = Some(CapturedRequest::buffered(snapshot.clone()));
                match cfg.intercept(id, snapshot, &self.event_tx).await {
                    Ok(InterceptDecision::Forward) => {
                        // Pass through unchanged — fall to the return below.
                    }
                    Ok(InterceptDecision::Modified {
                        method,
                        uri,
                        headers,
                        body,
                    }) => {
                        if let Ok(m) = method.parse() {
                            parts.method = m;
                        }
                        if let Ok(u) = uri.parse() {
                            parts.uri = u;
                        }
                        let hook_body = request_body.hook_bytes().clone();
                        if let Err(error) =
                            preserve_headers(&mut parts.headers, &mut parts.extensions, headers)
                        {
                            tracing::warn!(
                                "Edited request has invalid compatibility headers: {error}"
                            );
                            return CompatRequestOrResponse::Response(self.synthetic_response(
                                http::StatusCode::BAD_REQUEST,
                                proxy_error_headers(&error),
                                Bytes::from_static(b"Invalid edited headers"),
                            ));
                        }
                        if body != hook_body {
                            reconcile_edited_body_headers(&mut parts.headers, &body);
                            synchronize_preserved_headers(&parts.headers, &mut parts.extensions);
                        }
                        request_body.apply_modified_body(&hook_body, body);
                    }
                    Ok(InterceptDecision::Respond {
                        status,
                        headers,
                        body,
                    }) => {
                        return CompatRequestOrResponse::Response(self.intercepted_response(
                            status,
                            headers,
                            body::full(body.clone()),
                            Some(body),
                        ));
                    }
                    Ok(InterceptDecision::RespondStream {
                        status,
                        headers,
                        body,
                    }) => {
                        return CompatRequestOrResponse::Response(
                            self.intercepted_response(status, headers, body, None),
                        );
                    }
                    Ok(InterceptDecision::Block { status, body }) => {
                        // Short-circuit: captured_request is already set above.
                        let status_code = http::StatusCode::from_u16(status)
                            .unwrap_or(http::StatusCode::BAD_GATEWAY);
                        return CompatRequestOrResponse::Response(self.deliberate_response(
                            status_code,
                            http::HeaderMap::new(),
                            body,
                        ));
                    }
                    _ => {
                        // Timeout or sender dropped (intercept turned off):
                        // return 504 so the client gets a clear error.
                        tracing::warn!("Intercept timed out for id={id}, returning 504");
                        return CompatRequestOrResponse::Response(self.synthetic_response(
                            http::StatusCode::GATEWAY_TIMEOUT,
                            http::HeaderMap::new(),
                            Bytes::new(),
                        ));
                    }
                }

                let req = self.forward_request_from_body(parts, request_body);
                return CompatRequestOrResponse::Request(req);
            }
        }

        let req = self.forward_request_from_body(parts, request_body);
        CompatRequestOrResponse::Request(req)
    }
}

fn request_from_protocol(
    request: ProxyRequest,
) -> Result<Request<ProxyBody>, crate::header::HeaderConversionError> {
    let (head, body) = request.into_parts();
    let mut request = Request::new(body);
    *request.method_mut() = head.method;
    *request.uri_mut() = head.uri;
    *request.version_mut() = head.version;
    let compatibility = crate::header::to_http(&head.headers)?;
    *request.headers_mut() = compatibility.clone();
    request.extensions_mut().insert(PreservedHeaders {
        ordered: head.headers,
        compatibility,
    });
    Ok(request)
}

fn request_to_protocol(request: Request<ProxyBody>) -> ProxyRequest {
    let (parts, body) = request.into_parts();
    ProxyRequest::new(
        RequestHead::new(
            parts.method,
            parts.uri,
            parts.version,
            ordered_headers(&parts.headers, &parts.extensions),
        ),
        body,
    )
}

fn response_from_protocol(
    response: ProxyResponse,
) -> Result<Response<ProxyBody>, crate::header::HeaderConversionError> {
    let (informational, head, body) = response.into_parts();
    let mut response = Response::new(body);
    *response.status_mut() = head.status;
    *response.version_mut() = head.version;
    let compatibility = crate::header::to_http(&head.headers)?;
    *response.headers_mut() = compatibility.clone();
    response.extensions_mut().insert(PreservedHeaders {
        ordered: head.headers,
        compatibility,
    });
    if !informational.is_empty() {
        response
            .extensions_mut()
            .insert(InformationalResponses(informational));
    }
    Ok(response)
}

fn response_to_protocol(response: Response<ProxyBody>) -> ProxyResponse {
    let (mut parts, body) = response.into_parts();
    let informational = parts
        .extensions
        .remove::<InformationalResponses>()
        .map_or_else(Vec::new, |responses| responses.0);
    ProxyResponse::new(
        ResponseHead::new(
            parts.status,
            parts.version,
            ordered_headers(&parts.headers, &parts.extensions),
        ),
        body,
    )
    .with_informational(informational)
}

#[async_trait]
impl HttpHandler for CapturingHandler {
    fn synthetic_protocol_response(
        &mut self,
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    ) -> ProxyResponse {
        CapturingHandler::synthetic_protocol_response(self, status, headers, body)
    }

    fn take_pending_id(&mut self) -> Option<u64> {
        CapturingHandler::take_pending_id(self)
    }

    fn take_captured_request(&mut self) -> Option<ProxiedRequest> {
        CapturingHandler::take_captured_request(self)
    }

    fn send_event(&self, event: ProxyEvent) {
        CapturingHandler::send_event(self, event)
    }

    fn event_tx_clone(&self) -> mpsc::Sender<ProxyEvent> {
        CapturingHandler::event_tx_clone(self)
    }

    #[cfg(feature = "scripting")]
    fn script_engine_clone(&self) -> Option<Arc<crate::scripting::ScriptEngine>> {
        CapturingHandler::script_engine_clone(self)
    }

    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        request: ProxyRequest,
    ) -> RequestOrResponse {
        let request = match request_from_protocol(request) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!("Handler compatibility conversion failed: {error}");
                return RequestOrResponse::Response(response_to_protocol(self.synthetic_response(
                    http::StatusCode::BAD_REQUEST,
                    crate::handler::proxy_error_headers(&error),
                    Bytes::from_static(b"Invalid request headers"),
                )));
            }
        };

        match self.handle_compat_request(request).await {
            CompatRequestOrResponse::Request(request) => {
                RequestOrResponse::Request(request_to_protocol(request))
            }
            CompatRequestOrResponse::Response(response) => {
                RequestOrResponse::Response(response_to_protocol(response))
            }
        }
    }

    async fn handle_response(
        &mut self,
        _ctx: &HttpContext,
        response: ProxyResponse,
    ) -> ProxyResponse {
        let response = match response_from_protocol(response) {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!("Handler compatibility conversion failed: {error}");
                return response_to_protocol(self.synthetic_response(
                    http::StatusCode::BAD_GATEWAY,
                    crate::handler::proxy_error_headers(&error),
                    Bytes::from_static(b"Invalid upstream headers"),
                ));
            }
        };
        response_to_protocol(self.handle_upstream_response(response).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Method, StatusCode, Uri, Version};

    fn collected(data: impl Into<Bytes>) -> CollectedBody {
        CollectedBody {
            data: data.into(),
            trailers: None,
        }
    }

    fn interleaved_headers() -> HeaderBlock {
        HeaderBlock::from_fields([
            HeaderField::new("X-Order", "first").unwrap(),
            HeaderField::new("X-Middle", "second").unwrap(),
            HeaderField::new("X-Order", "third").unwrap(),
        ])
    }

    fn proxied_request() -> ProxiedRequest {
        let mut headers = HeaderMap::new();
        headers.insert("x-original", "yes".parse().unwrap());
        ProxiedRequest::new(
            Method::POST,
            "http://example.test/path?x=1".parse::<Uri>().unwrap(),
            Version::HTTP_11,
            crate::header::from_http(&headers),
            Bytes::from_static(b"request body"),
            100,
        )
    }

    #[tokio::test]
    async fn cloned_handler_does_not_own_the_original_pending_request() {
        let (events, mut received) = mpsc::channel(10);
        let mut handler = CapturingHandler::new(events);
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));
        let request = ProxyRequest::new(
            RequestHead::new(
                Method::GET,
                "https://news.ycombinator.com/".parse().unwrap(),
                Version::HTTP_11,
                HeaderBlock::new(),
            ),
            ProxyBody::empty(),
        );
        let RequestOrResponse::Request(forwarded) = handler.handle_request(&context, request).await
        else {
            panic!("request should forward");
        };
        forwarded.body.collect().await.unwrap();
        drop(handler.clone());
        assert!(
            received.try_recv().is_err(),
            "a configuration clone cannot cancel the original exchange"
        );
        drop(handler);
        let ProxyEvent::RequestComplete { cancelled, .. } = received.try_recv().unwrap() else {
            panic!("missing cancellation");
        };
        assert!(cancelled);
    }

    async fn body_bytes(response: Response<ProxyBody>) -> Bytes {
        response.into_body().collect().await.unwrap().to_bytes()
    }

    #[cfg(feature = "scripting")]
    fn encode_test_body(encoding: &str, body: &'static [u8]) -> Bytes {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_ENCODING, encoding.parse().unwrap());
        crate::encoding::encode_from_hook(&mut headers, Bytes::from_static(body))
    }

    #[test]
    fn debug_does_not_expose_large_captured_request() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let debug = format!("{handler:?}");

        assert!(debug.contains("CapturingHandler"));
        assert!(debug.contains("captured_request: true"));
        assert!(debug.contains(".."));
        assert!(!debug.contains("example.test"));
        assert!(!debug.contains("/path"));
        assert!(!debug.contains("x-original"));
        assert!(!debug.contains("request body"));
    }

    #[test]
    fn edited_body_headers_drop_wire_encodings_and_refresh_length() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        headers.insert(http::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        headers.insert(http::header::CONTENT_LENGTH, "999".parse().unwrap());

        reconcile_edited_body_headers(&mut headers, &Bytes::from_static(b"edited"));

        assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
        assert!(!headers.contains_key(http::header::CONTENT_ENCODING));
        assert_eq!(headers[http::header::CONTENT_LENGTH], "6");
    }

    #[test]
    fn compatibility_mutation_keeps_unrelated_interleaved_headers() {
        let ordered = interleaved_headers();
        let mut headers = crate::header::to_http(&ordered).unwrap();
        let mut extensions = http::Extensions::new();
        extensions.insert(PreservedHeaders {
            ordered: ordered.clone(),
            compatibility: headers.clone(),
        });

        headers.insert(http::header::CONTENT_LENGTH, "6".parse().unwrap());
        synchronize_preserved_headers(&headers, &mut extensions);

        let synchronized = ordered_headers(&headers, &extensions);
        assert_eq!(
            synchronized.iter().take(3).collect::<Vec<_>>(),
            ordered.iter().collect::<Vec<_>>()
        );
        assert_eq!(synchronized.get(b"content-length"), Some(b"6".as_slice()));
    }

    #[tokio::test]
    async fn native_handler_preserves_interleaved_request_headers() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        let headers = interleaved_headers();
        let request = ProxyRequest::new(
            RequestHead::new(
                Method::GET,
                "http://example.test/".parse().unwrap(),
                Version::HTTP_11,
                headers.clone(),
            ),
            body::empty(),
        );
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));

        let RequestOrResponse::Request(forwarded) = handler.handle_request(&context, request).await
        else {
            panic!("request should be forwarded");
        };

        assert_eq!(forwarded.head.headers, headers);
    }

    #[tokio::test]
    async fn native_handler_preserves_interleaved_response_headers() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        let headers = interleaved_headers();
        let response = ProxyResponse::new(
            ResponseHead::new(StatusCode::OK, Version::HTTP_11, headers.clone()),
            body::empty(),
        )
        .with_informational(vec![ResponseHead::new(
            StatusCode::EARLY_HINTS,
            Version::HTTP_11,
            HeaderBlock::from_fields([HeaderField::new("Link", "</style.css>").unwrap()]),
        )]);
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));

        let forwarded = handler.handle_response(&context, response).await;

        assert_eq!(forwarded.head.headers, headers);
        assert_eq!(forwarded.informational.len(), 1);
        assert_eq!(forwarded.informational[0].status, StatusCode::EARLY_HINTS);
        assert_eq!(
            forwarded.informational[0].headers.get("link"),
            Some(b"</style.css>".as_slice())
        );
    }

    #[tokio::test]
    async fn replay_capture_preserves_interleaved_response_headers() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));
        let headers = interleaved_headers();

        handler
            .record_protocol_response(ProxyResponse::new(
                ResponseHead::new(StatusCode::OK, Version::HTTP_11, headers.clone()),
                body::empty(),
            ))
            .await
            .unwrap();

        let ProxyEvent::RequestComplete { response, .. } = event_rx.recv().await.unwrap() else {
            panic!("replay should complete");
        };
        assert_eq!(response.headers(), &headers);
    }

    #[tokio::test]
    async fn captured_flow_preserves_interleaved_request_headers() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        let headers = interleaved_headers();
        let request = ProxyRequest::new(
            RequestHead::new(
                Method::GET,
                "http://example.test/".parse().unwrap(),
                Version::HTTP_11,
                headers.clone(),
            ),
            body::full(Bytes::from_static(b"request")),
        );
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));

        let RequestOrResponse::Request(forwarded) = handler.handle_request(&context, request).await
        else {
            panic!("request should be forwarded");
        };
        forwarded.body.collect().await.unwrap();
        let response = handler
            .handle_response(
                &context,
                ProxyResponse::new(
                    ResponseHead::new(StatusCode::OK, Version::HTTP_11, HeaderBlock::new()),
                    body::empty(),
                ),
            )
            .await;
        response.body.collect().await.unwrap();

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), event_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ProxyEvent::RequestComplete { request, .. } = event else {
            panic!("flow should complete");
        };
        assert_eq!(request.headers(), &headers);
    }

    #[tokio::test]
    async fn finish_buffered_response_uses_pending_id_and_rebuilds_response_body() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(77);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (mut parts, _) = Response::builder()
            .status(StatusCode::ACCEPTED)
            .header("x-response", "ok")
            .body(())
            .unwrap()
            .into_parts();
        parts.version = Version::HTTP_11;

        let response =
            handler.finish_buffered_response(parts, collected(Bytes::from_static(b"accepted")));

        assert_eq!(body_bytes(response).await.as_ref(), b"accepted");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                ..
            } => {
                assert_eq!(id, 77);
                assert_eq!(request.uri().path(), "/path");
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(response.headers().get("x-response"), Some(b"ok".as_slice()));
                assert_eq!(response.body().as_ref(), b"accepted");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn finish_buffered_response_without_captured_request_sends_no_event() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        let (parts, _) = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(())
            .unwrap()
            .into_parts();

        let response = handler.finish_buffered_response(parts, CollectedBody::default());

        assert!(body_bytes(response).await.is_empty());
        assert!(event_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn finish_buffered_response_preserves_unedited_trailers() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        let (parts, _) = Response::builder().body(()).unwrap().into_parts();
        let mut trailers = HeaderBlock::new();
        trailers.add("x-checksum", "abc").unwrap();

        let response = handler.finish_buffered_response(
            parts,
            CollectedBody {
                data: Bytes::from_static(b"body"),
                trailers: Some(trailers.clone()),
            },
        );
        let collected = response.into_body().collect().await.unwrap();

        assert_eq!(collected.data.as_ref(), b"body");
        assert_eq!(collected.trailers, Some(trailers));
    }

    #[tokio::test]
    async fn replay_counts_the_full_response_with_a_bounded_preview() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.body_capture_limit = Some(4);
        handler.pending_id = Some(78);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));
        handler
            .record_upstream_response(Response::new(body::full(Bytes::from_static(
                b"response body",
            ))))
            .await;
        let ProxyEvent::RequestComplete {
            response,
            cancelled,
            ..
        } = event_rx.recv().await.unwrap()
        else {
            panic!("replay should complete");
        };
        assert!(!cancelled);
        assert_eq!(response.body().as_ref(), b"resp");
        assert_eq!(response.body_metadata().total_seen, 13);
        assert!(response.body_metadata().truncated);
    }

    #[tokio::test]
    async fn synthetic_response_returns_body_and_emits_completion() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(78);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let mut headers = HeaderMap::new();
        headers.insert("x-synthetic", "yes".parse().unwrap());
        let response = handler.synthetic_response(
            StatusCode::BAD_GATEWAY,
            headers,
            Bytes::from_static(b"synthetic body"),
        );

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(response.headers()["x-synthetic"], "yes");
        assert_eq!(body_bytes(response).await.as_ref(), b"synthetic body");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                ..
            } => {
                assert_eq!(id, 78);
                assert_eq!(request.uri().path(), "/path");
                assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
                assert_eq!(
                    response.headers().get("x-synthetic"),
                    Some(b"yes".as_slice())
                );
                assert_eq!(response.body().as_ref(), b"synthetic body");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn proxy_error_header_marks_generated_errors_without_changing_upstream_responses() {
        for code in [200, 302, 400, 403, 500, 502, 503, 504, 599] {
            let status = StatusCode::from_u16(code).unwrap();
            let response = pure_synthetic_protocol_response(
                status,
                HeaderMap::new(),
                Bytes::from_static(b"details stay in the body"),
            );
            let expected = (status.is_client_error() || status.is_server_error()).then(|| {
                status
                    .canonical_reason()
                    .unwrap_or(status.as_str())
                    .as_bytes()
            });
            assert_eq!(
                response.head.headers.get("x-proxelar-proxy-error"),
                expected
            );
            assert_eq!(
                response.body.collect().await.unwrap().data.as_ref(),
                b"details stay in the body"
            );

            let (event_tx, _event_rx) = mpsc::channel(1);
            let mut handler = CapturingHandler::new(event_tx);
            let response = handler
                .handle_upstream_response(
                    Response::builder()
                        .status(status)
                        .body(body::full(Bytes::from_static(b"upstream body")))
                        .unwrap(),
                )
                .await;
            assert_eq!(response.status(), status);
            assert!(!response.headers().contains_key("x-proxelar-proxy-error"));
            assert_eq!(body_bytes(response).await.as_ref(), b"upstream body");
        }
    }

    #[tokio::test]
    async fn chosen_error_responses_are_not_marked_as_proxy_errors() {
        let directory = tempfile::tempdir().unwrap();
        let mut rules = crate::rules::RouteRules::default();
        rules
            .map_local("http://local.test/", directory.path())
            .unwrap();
        rules.rules.push(crate::rules::RouteRule::Mock {
            url_prefix: "http://mock.test/".to_owned(),
            method: None,
            status: 503,
            headers: vec![],
            body: "mocked outage".to_owned(),
        });
        let (events, _receiver) = mpsc::channel(10);
        let mut handler = CapturingHandler::new(events).with_route_rules(Arc::new(rules));
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));
        for (uri, status) in [
            ("http://mock.test/status", StatusCode::SERVICE_UNAVAILABLE),
            ("http://local.test/missing.txt", StatusCode::NOT_FOUND),
        ] {
            let request = ProxyRequest::new(
                RequestHead::new(
                    Method::GET,
                    uri.parse().unwrap(),
                    Version::HTTP_11,
                    HeaderBlock::new(),
                ),
                ProxyBody::empty(),
            );
            let RequestOrResponse::Response(response) =
                handler.handle_request(&context, request).await
            else {
                panic!("expected a rule response for {uri}");
            };
            assert_eq!(response.head.status, status, "{uri}");
            assert!(
                response
                    .head
                    .headers
                    .get("x-proxelar-proxy-error")
                    .is_none(),
                "{uri}"
            );
        }
    }

    #[test]
    fn proxy_error_header_preserves_the_error_text_and_rejects_header_injection() {
        let directory = tempfile::tempdir().unwrap();
        let error = std::fs::read(directory.path().join("missing")).unwrap_err();
        let (parts, _) = synthetic_response_parts(
            StatusCode::BAD_GATEWAY,
            proxy_error_headers(&error),
            Bytes::new(),
        );
        assert_eq!(parts.headers["x-proxelar-proxy-error"], error.to_string());
        assert!(proxy_error_headers(&"first line\r\nx-injected: yes").is_empty());
    }

    #[tokio::test]
    async fn stream_response_forwards_full_body_and_emits_capped_snapshots() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.body_capture_limit = Some(4);
        handler.pending_id = Some(88);

        let (req_parts, _) = Request::builder()
            .method(Method::POST)
            .uri("http://example.test/upload")
            .body(())
            .unwrap()
            .into_parts();
        let request_capture = BodyCapture::new(Some(4));
        request_capture.append(&Bytes::from_static(b"abcdef"));
        let request_done = Arc::new(Notify::new());
        request_done.notify_one();
        handler.captured_request = Some(CapturedRequest::streaming(
            &req_parts,
            request_capture,
            request_done,
            10,
        ));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .unwrap()
            .into_parts();
        let response = handler
            .stream_response(parts, body::full(Bytes::from_static(b"uvwxyz")))
            .await;

        assert_eq!(body_bytes(response).await.as_ref(), b"uvwxyz");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                ..
            } => {
                assert_eq!(id, 88);
                assert_eq!(request.body().as_ref(), b"abcd");
                assert_eq!(response.body().as_ref(), b"uvwx");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_response_emits_partial_capture_when_body_is_dropped() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(90);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .unwrap()
            .into_parts();
        let response = handler
            .stream_response(parts, body::full(Bytes::from_static(b"not consumed")))
            .await;

        drop(response);

        match event_rx.try_recv().unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                cancelled,
                ..
            } => {
                assert_eq!(id, 90);
                assert_eq!(request.uri().path(), "/path");
                assert_eq!(response.status(), StatusCode::OK);
                assert!(response.body().is_empty());
                assert!(response.body_metadata().truncated);
                assert!(cancelled);
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_response_emits_for_already_empty_body() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(89);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(())
            .unwrap()
            .into_parts();

        let response = handler.stream_response(parts, body::empty()).await;

        assert!(body_bytes(response).await.is_empty());
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                ..
            } => {
                assert_eq!(id, 89);
                assert_eq!(request.uri().path(), "/path");
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
                assert!(response.body().is_empty());
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_response_waits_for_streaming_request_capture_before_empty_response_event() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(91);

        let (req_parts, _) = Request::builder()
            .method(Method::POST)
            .uri("http://example.test/upload")
            .body(())
            .unwrap()
            .into_parts();
        let request_capture = BodyCapture::new(Some(10));
        request_capture.append(&Bytes::from_static(b"abc"));
        let request_done = Arc::new(Notify::new());
        handler.captured_request = Some(CapturedRequest::streaming(
            &req_parts,
            request_capture.clone(),
            Arc::clone(&request_done),
            10,
        ));

        let (parts, _) = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(())
            .unwrap()
            .into_parts();
        let response = handler.stream_response(parts, body::empty()).await;

        assert!(body_bytes(response).await.is_empty());
        tokio::task::yield_now().await;
        assert!(event_rx.try_recv().is_err());

        request_capture.append(&Bytes::from_static(b"def"));
        request_done.notify_one();

        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                ..
            } => {
                assert_eq!(id, 91);
                assert_eq!(request.body().as_ref(), b"abcdef");
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn collect_body_returns_streaming_body_when_limit_is_exceeded() {
        match collect_body(
            body::full(Bytes::from_static(b"abcdef")),
            Some(4),
            "response",
        )
        .await
        {
            BodyCollection::Complete(_) => panic!("expected limit fallback"),
            BodyCollection::Exceeded { captured, body } => {
                assert_eq!(captured.as_ref(), b"abcd");
                assert_eq!(body.collect().await.unwrap().to_bytes().as_ref(), b"abcdef");
            }
            BodyCollection::Failed { .. } => panic!("unexpected body error"),
        }
    }

    #[tokio::test]
    async fn collect_body_buffers_full_body_when_unlimited() {
        match collect_body(body::full(Bytes::from_static(b"abcdef")), None, "response").await {
            BodyCollection::Complete(body) => assert_eq!(body.data.as_ref(), b"abcdef"),
            BodyCollection::Exceeded { .. } => panic!("expected complete body"),
            BodyCollection::Failed { .. } => panic!("unexpected body error"),
        }
    }

    #[tokio::test]
    async fn collect_body_preserves_trailers() {
        let mut trailers = HeaderBlock::new();
        trailers.add("x-checksum", "abc").unwrap();
        let input = ProxyBody::from_frames([
            Ok(BodyFrame::Data(Bytes::from_static(b"data"))),
            Ok(BodyFrame::Trailers(trailers.clone())),
        ]);

        match collect_body(input, None, "response").await {
            BodyCollection::Complete(body) => {
                assert_eq!(body.data.as_ref(), b"data");
                assert_eq!(body.trailers, Some(trailers));
            }
            _ => panic!("expected complete body"),
        }
    }

    #[tokio::test]
    async fn collect_body_propagates_stream_errors_after_buffered_data() {
        let input = ProxyBody::from_frames([
            Ok(BodyFrame::Data(Bytes::from_static(b"partial"))),
            Err(ProtocolError::new(ErrorKind::Io, "upstream reset")),
        ]);

        let BodyCollection::Failed { captured, mut body } =
            collect_body(input, None, "response").await
        else {
            panic!("expected body error");
        };
        assert_eq!(captured.as_ref(), b"partial");
        assert_eq!(
            body.next().await.unwrap().unwrap(),
            BodyFrame::Data(captured)
        );
        assert_eq!(
            body.next().await.unwrap().unwrap_err().to_string(),
            "upstream reset"
        );
    }

    #[tokio::test]
    async fn handle_replayed_request_forwards_without_intercept() {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);

        let request = handler
            .handle_replayed_request(proxied_request().with_replay_of(Some(7)))
            .await
            .unwrap();

        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/path");
        assert_eq!(request.headers().get("x-original"), Some(b"yes".as_slice()));
        let body = request.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"request body");
        assert!(handler.pending_id.is_some());
        let captured = handler.take_captured_request().unwrap();
        assert_eq!(captured.uri().path(), "/path");
        assert_eq!(captured.replay_of(), Some(7));
    }

    #[test]
    fn take_pending_id_and_event_sender_clone_return_internal_state() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx);
        handler.pending_id = Some(123);

        assert_eq!(handler.take_pending_id(), Some(123));
        assert_eq!(handler.take_pending_id(), None);

        handler
            .event_tx_clone()
            .try_send(ProxyEvent::Error {
                message: "cloned sender".to_owned(),
            })
            .unwrap();
        assert_eq!(
            event_rx.try_recv().unwrap().to_string_for_test(),
            "cloned sender"
        );
    }

    #[tokio::test]
    async fn handle_replayed_request_applies_modified_intercept_decision() {
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let intercept = InterceptConfig::new();
        intercept.set_enabled(true);
        let mut handler = CapturingHandler::new(event_tx).with_intercept(Arc::clone(&intercept));

        let task =
            tokio::spawn(async move { handler.handle_replayed_request(proxied_request()).await });

        let id = match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestIntercepted { id, request } => {
                assert_eq!(request.uri().path(), "/path");
                id
            }
            other => panic!("expected RequestIntercepted, got {other:?}"),
        };

        let mut headers = HeaderMap::new();
        headers.insert("x-modified", "yes".parse().unwrap());
        assert!(intercept.resolve(
            id,
            InterceptDecision::Modified {
                method: "PUT".to_owned(),
                uri: "http://example.test/changed".to_owned(),
                headers: crate::header::from_http(&headers),
                body: Bytes::from_static(b"changed body"),
            },
        ));

        let request = task.await.unwrap().unwrap();
        assert_eq!(request.method(), Method::PUT);
        assert_eq!(request.uri().path(), "/changed");
        assert_eq!(request.headers().get("x-modified"), Some(b"yes".as_slice()));
        let body = request.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"changed body");
    }

    #[tokio::test]
    async fn handle_replayed_request_forward_intercept_decision_keeps_original_request() {
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let intercept = InterceptConfig::new();
        intercept.set_enabled(true);
        let mut handler = CapturingHandler::new(event_tx).with_intercept(Arc::clone(&intercept));

        let task =
            tokio::spawn(async move { handler.handle_replayed_request(proxied_request()).await });

        let id = match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestIntercepted { id, request } => {
                assert_eq!(request.method(), Method::POST);
                assert_eq!(request.uri().path(), "/path");
                id
            }
            other => panic!("expected RequestIntercepted, got {other:?}"),
        };

        assert!(intercept.resolve(id, InterceptDecision::Forward));

        let request = task.await.unwrap().unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/path");
        assert_eq!(request.headers().get("x-original"), Some(b"yes".as_slice()));
        let body = request.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"request body");
    }

    #[tokio::test]
    async fn handle_replayed_request_block_decision_emits_synthetic_completion() {
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let intercept = InterceptConfig::new();
        intercept.set_enabled(true);
        let mut handler = CapturingHandler::new(event_tx).with_intercept(Arc::clone(&intercept));

        let task =
            tokio::spawn(async move { handler.handle_replayed_request(proxied_request()).await });

        let id = match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestIntercepted { id, .. } => id,
            other => panic!("expected RequestIntercepted, got {other:?}"),
        };

        assert!(intercept.resolve(
            id,
            InterceptDecision::Block {
                status: 418,
                body: Bytes::from_static(b"blocked"),
            },
        ));

        assert!(task.await.unwrap().is_none());
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete {
                request, response, ..
            } => {
                assert_eq!(request.uri().path(), "/path");
                assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
                assert_eq!(response.body().as_ref(), b"blocked");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn handle_replayed_request_forwards_when_intercept_event_channel_is_full() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        event_tx
            .try_send(ProxyEvent::Error {
                message: "fill channel".to_owned(),
            })
            .unwrap();
        let intercept = InterceptConfig::new();
        intercept.set_enabled(true);
        let mut handler = CapturingHandler::new(event_tx).with_intercept(intercept);

        let request = handler
            .handle_replayed_request(proxied_request())
            .await
            .unwrap();

        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            event_rx.recv().await.unwrap().to_string_for_test(),
            "fill channel"
        );
    }

    #[tokio::test]
    async fn send_event_drops_full_or_closed_channels_without_panicking() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let handler = CapturingHandler::new(event_tx);
        handler.send_event(ProxyEvent::Error {
            message: "first".to_owned(),
        });
        handler.send_event(ProxyEvent::Error {
            message: "second".to_owned(),
        });
        assert_eq!(event_rx.recv().await.unwrap().to_string_for_test(), "first");

        drop(event_rx);
        handler.send_event(ProxyEvent::Error {
            message: "closed".to_owned(),
        });
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn scripting_request_trailers_survive_header_edits_but_not_body_replacement() {
        for (script, expected_body, preserve_trailers) in [
            ("req.headers:set('x-script', 'yes')", "original", true),
            ("req.body = 'edited'", "edited", false),
            ("error('script failed')", "original", true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let script_path = directory.path().join("request.lua");
            std::fs::write(
                &script_path,
                format!("function on_request(req) {script}; return req end"),
            )
            .unwrap();
            let engine = Arc::new(crate::scripting::ScriptEngine::new(&script_path).unwrap());
            let (event_tx, _event_rx) = mpsc::channel(1);
            let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
            let trailers =
                HeaderBlock::from_fields([
                    HeaderField::new("x-checksum", "original-checksum").unwrap()
                ]);
            let request = ProxyRequest::new(
                RequestHead::new(
                    Method::POST,
                    "http://example.test/".parse().unwrap(),
                    Version::HTTP_11,
                    HeaderBlock::new(),
                ),
                ProxyBody::from_frames([
                    Ok(BodyFrame::Data(Bytes::from_static(b"original"))),
                    Ok(BodyFrame::Trailers(trailers.clone())),
                ]),
            );
            let context =
                HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));
            let RequestOrResponse::Request(request) =
                handler.handle_request(&context, request).await
            else {
                panic!("request should be forwarded");
            };
            if script.starts_with("req.headers") {
                assert_eq!(request.headers().get("x-script"), Some(b"yes".as_slice()));
            }
            let collected = request.body.collect().await.unwrap();
            assert_eq!(collected.data, expected_body);
            assert_eq!(collected.trailers, preserve_trailers.then_some(trailers));
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn scripting_short_circuit_preserves_ordered_headers_in_response_and_capture() {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("response.lua");
        std::fs::write(
            &script,
            "function on_request(req) return {status=200, headers=req.headers, body='ok'} end",
        )
        .unwrap();
        let engine = Arc::new(crate::scripting::ScriptEngine::new(&script).unwrap());
        let (events, mut receiver) = mpsc::channel(10);
        let mut handler = CapturingHandler::new(events).with_script_engine(engine);
        let mut headers = interleaved_headers();
        headers.add("X-Binary", [0x80, 0xff]).unwrap();
        let request = ProxyRequest::new(
            RequestHead::new(
                Method::GET,
                "http://example.test/".parse().unwrap(),
                Version::HTTP_11,
                headers.clone(),
            ),
            ProxyBody::empty(),
        );
        let context = HttpContext::new(crate::ClientInfo::Ip("127.0.0.1:12345".parse().unwrap()));
        let RequestOrResponse::Response(response) = handler.handle_request(&context, request).await
        else {
            panic!("expected short-circuit response");
        };
        assert_eq!(response.head.headers, headers);
        assert_eq!(response.body.collect().await.unwrap().data, "ok");
        loop {
            if let ProxyEvent::RequestComplete { response, .. } = receiver.recv().await.unwrap() {
                assert_eq!(response.headers(), &headers);
                break;
            }
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_runs_script_response_hook() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                res.status = 201
                res.headers["x-script"] = "yes"
                res.body = "scripted"
                return res
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .unwrap()
            .into_parts();

        let response =
            handler.finish_buffered_response(parts, collected(Bytes::from_static(b"original")));

        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()["x-script"], "yes");
        assert_eq!(body_bytes(response).await.as_ref(), b"scripted");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete { response, .. } => {
                assert_eq!(response.status(), StatusCode::CREATED);
                assert_eq!(response.headers().get("x-script"), Some(b"yes".as_slice()));
                assert_eq!(response.body().as_ref(), b"scripted");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_decodes_and_reencodes_compressed_body() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        // The script must see the decoded plaintext, not the brotli bytes.
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                assert(res.body == "original plaintext",
                    "expected decoded body, got: " .. res.body)
                res.body = "scripted body"
                return res
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        // Brotli-compress the upstream body the handler will receive.
        let mut enc_headers = http::HeaderMap::new();
        enc_headers.insert(http::header::CONTENT_ENCODING, "br".parse().unwrap());
        let compressed = crate::encoding::encode_from_hook(
            &mut enc_headers,
            Bytes::from_static(b"original plaintext"),
        );

        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .header("content-encoding", "br")
            .body(())
            .unwrap()
            .into_parts();

        let response = handler.finish_buffered_response(parts, collected(compressed));

        // Output stays brotli-encoded with a refreshed content-length.
        assert_eq!(response.headers()["content-encoding"], "br");
        let wire = body_bytes(response).await;
        assert!(
            !wire.as_ref().starts_with(b"scripted"),
            "body was not re-encoded"
        );

        let mut dec_headers = http::HeaderMap::new();
        dec_headers.insert(http::header::CONTENT_ENCODING, "br".parse().unwrap());
        let decoded = crate::encoding::decode_for_hook(&dec_headers, &wire).unwrap();
        assert_eq!(decoded.as_ref(), b"scripted body");
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_serves_plaintext_when_encoding_removed() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                assert(res.body == "original plaintext")
                res.headers["content-encoding"] = nil
                return res
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let compressed = encode_test_body("br", b"original plaintext");
        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .header("content-encoding", "br")
            .body(())
            .unwrap()
            .into_parts();

        let response = handler.finish_buffered_response(parts, collected(compressed));

        assert!(response.headers().get("content-encoding").is_none());
        assert_eq!(response.headers()["content-length"], "18");
        assert_eq!(body_bytes(response).await.as_ref(), b"original plaintext");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete { response, .. } => {
                assert!(response.headers().get("content-encoding").is_none());
                assert_eq!(response.body().as_ref(), b"original plaintext");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_reencodes_when_encoding_changes_without_body_change() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                assert(res.body == "original plaintext")
                res.headers["content-encoding"] = "gzip"
                return res
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let compressed = encode_test_body("br", b"original plaintext");
        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .header("content-encoding", "br")
            .body(())
            .unwrap()
            .into_parts();

        let response = handler.finish_buffered_response(parts, collected(compressed));

        assert_eq!(response.headers()["content-encoding"], "gzip");
        let wire = body_bytes(response).await;
        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        let decoded = crate::encoding::decode_for_hook(&headers, &wire).unwrap();
        assert_eq!(decoded.as_ref(), b"original plaintext");
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn request_script_error_passes_original_message_through() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_request(req)
                error("boom")
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        let request = Request::builder()
            .method(Method::POST)
            .uri("http://example.test/pass-through")
            .header("x-original", "yes")
            .body(body::full(Bytes::from_static(b"original")))
            .unwrap();

        let CompatRequestOrResponse::Request(request) =
            handler.handle_compat_request(request).await
        else {
            panic!("script error unexpectedly short-circuited request");
        };
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/pass-through");
        assert_eq!(request.headers()["x-original"], "yes");
        assert_eq!(
            request.into_body().collect().await.unwrap().data,
            Bytes::from_static(b"original")
        );
    }

    #[tokio::test]
    async fn disk_capture_of_a_disconnected_client_completes_only_when_configured() {
        use futures_util::StreamExt as _;
        use std::io::Read as _;

        let original =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        for completion in [
            None,
            Some(body::CaptureCompletion::new(
                1,
                std::time::Duration::from_secs(30),
            )),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (events, mut receiver) = mpsc::channel(1);
            let mut handler = CapturingHandler::new(events)
                .with_body_capture_limit(None)
                .with_body_capture_directory(Some(directory.path().to_path_buf()))
                .with_capture_completion(completion.clone());
            handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));
            let frames = original
                .chunks(8192)
                .map(|chunk| Ok(BodyFrame::Data(Bytes::copy_from_slice(chunk))))
                .collect::<Vec<_>>();
            let response = handler
                .handle_upstream_response(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(
                            ProxyBody::from_frames(frames)
                                .with_exact_length(original.len() as u64)
                                .with_trailer_hint(false),
                        )
                        .unwrap(),
                )
                .await;
            // The client reads the start of the response and disconnects.
            let mut body = response.into_body();
            assert!(matches!(body.next().await, Some(Ok(BodyFrame::Data(_)))));
            drop(body);

            let ProxyEvent::RequestComplete {
                response,
                body_file,
                cancelled,
                ..
            } = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected completion");
            };
            assert!(cancelled);
            assert!(response.body_metadata().truncated);
            match completion {
                Some(_) => {
                    let mut captured = Vec::new();
                    (&*body_file.unwrap()).read_to_end(&mut captured).unwrap();
                    assert_eq!(captured, original);
                    assert_eq!(response.body_metadata().total_seen, original.len());
                }
                None => {
                    assert!(body_file.is_none());
                    assert!(response.body_metadata().total_seen < original.len());
                }
            }
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn disk_capture_preserves_lua_header_edits_and_explicit_empty_bodies() {
        use std::io::{Read as _, Write as _};

        let original =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        assert!(original.len() > body::CAPTURE_BUFFER_SIZE);
        for length in [11, original.len()] {
            for clear_body in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let mut script = tempfile::NamedTempFile::new().unwrap();
                write!(script, "function on_response(req, res)\n res.headers['x-preview-size'] = tostring(#res.body)\n {}\n return res\nend", if clear_body { "res.body = ''" } else { "" }).unwrap();
                script.flush().unwrap();
                let engine = Arc::new(crate::scripting::ScriptEngine::new(script.path()).unwrap());
                let (events, mut receiver) = mpsc::channel(1);
                let mut handler = CapturingHandler::new(events)
                    .with_body_capture_directory(Some(directory.path().to_path_buf()))
                    .with_script_engine(engine);
                handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));
                let frames = original[..length]
                    .chunks(8192)
                    .map(|chunk| Ok(BodyFrame::Data(Bytes::copy_from_slice(chunk))))
                    .collect::<Vec<_>>();
                let response = handler
                    .handle_upstream_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(ProxyBody::from_frames(frames))
                            .unwrap(),
                    )
                    .await;
                assert_eq!(
                    response.headers()["x-preview-size"],
                    length.min(body::CAPTURE_BUFFER_SIZE).to_string()
                );
                let expected = if clear_body {
                    &[][..]
                } else {
                    &original[..length]
                };
                assert_eq!(body_bytes(response).await.as_ref(), expected);
                let ProxyEvent::RequestComplete {
                    response,
                    body_file,
                    cancelled,
                    ..
                } = receiver.recv().await.unwrap()
                else {
                    panic!("expected completion");
                };
                assert!(!cancelled);
                assert!(response.body().is_empty());
                assert_eq!(response.body_metadata().total_seen, expected.len());
                assert_eq!(response.body_metadata().truncated, !expected.is_empty());
                let file = body_file.unwrap();
                let mut captured = Vec::new();
                (&*file).read_to_end(&mut captured).unwrap();
                assert_eq!(captured, expected);
            }
        }
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_passes_through_on_script_response_error() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                error("boom")
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, _event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .unwrap()
            .into_parts();

        let response =
            handler.finish_buffered_response(parts, collected(Bytes::from_static(b"original")));

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_bytes(response).await.as_ref(), b"original");
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn finish_buffered_response_passes_through_when_script_returns_nil_response() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(
            br#"
            function on_response(req, res)
                return nil
            end
            "#,
        )
        .unwrap();
        file.flush().unwrap();

        let engine = Arc::new(crate::scripting::ScriptEngine::new(file.path()).unwrap());
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let mut handler = CapturingHandler::new(event_tx).with_script_engine(engine);
        handler.captured_request = Some(CapturedRequest::buffered(proxied_request()));

        let (parts, _) = Response::builder()
            .status(StatusCode::OK)
            .header("x-original-response", "yes")
            .body(())
            .unwrap()
            .into_parts();

        let response =
            handler.finish_buffered_response(parts, collected(Bytes::from_static(b"original")));

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-original-response"], "yes");
        assert_eq!(body_bytes(response).await.as_ref(), b"original");
        match event_rx.recv().await.unwrap() {
            ProxyEvent::RequestComplete { response, .. } => {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers().get("x-original-response"),
                    Some(b"yes".as_slice())
                );
                assert_eq!(response.body().as_ref(), b"original");
            }
            other => panic!("expected RequestComplete, got {other:?}"),
        }
    }

    trait ProxyEventTestExt {
        fn to_string_for_test(&self) -> &str;
    }

    impl ProxyEventTestExt for ProxyEvent {
        fn to_string_for_test(&self) -> &str {
            match self {
                ProxyEvent::Error { message } => message,
                _ => "",
            }
        }
    }
}
