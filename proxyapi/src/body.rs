use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use proxelar_proto::{BodyFrame, BodyResult, CollectedBody};
use std::collections::VecDeque;
use std::io::Seek as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncWrite, BufWriter};

pub use proxelar_proto::ProxyBody;

// A disk capture must bound its memory independently of the total file limit.
pub(crate) const CAPTURE_BUFFER_SIZE: usize = 64 * 1024;

/// Finishes disk captures whose client disconnected before the end of the
/// response.
///
/// Clients such as manifest readers stop reading a valid response on purpose.
/// By default the proxy then stops reading the origin and discards the partial
/// capture. With this policy it keeps reading a response whose declared length
/// fits [`ProxyConfig::body_capture_limit`](crate::ProxyConfig::body_capture_limit),
/// so the completion event still carries the complete file. The client never
/// sees those bytes: the proxy spends origin traffic and an origin connection
/// on a client that left, which is why the policy is opt-in and bounded.
///
/// Attach it with
/// [`Proxy::with_capture_completion`](crate::Proxy::with_capture_completion) or
/// [`CapturingHandler::with_capture_completion`](crate::CapturingHandler::with_capture_completion).
/// It only applies to disk capture. Clones share the same concurrency limit.
#[derive(Clone, Debug)]
pub struct CaptureCompletion {
    permits: Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
}

impl CaptureCompletion {
    /// Finish at most `max_concurrent` captures at once, giving each `timeout`
    /// from the moment its client disconnected.
    ///
    /// A disconnect beyond `max_concurrent`, and a capture that does not finish
    /// within `timeout`, are discarded as without this policy.
    #[must_use]
    pub fn new(max_concurrent: usize, timeout: std::time::Duration) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(
                max_concurrent.min(tokio::sync::Semaphore::MAX_PERMITS),
            )),
            timeout,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct BodyCapture {
    inner: Arc<Mutex<BodyCaptureState>>,
    limit: Option<usize>,
    completion: Option<CaptureCompletion>,
}

#[derive(Clone, Debug)]
pub(crate) struct BodySnapshot {
    pub bytes: Bytes,
    pub file: Option<Arc<std::fs::File>>,
    pub truncated: bool,
    pub cancelled: bool,
    pub total_seen: usize,
}

#[derive(Debug)]
struct BodyCaptureState {
    bytes: BytesMut,
    disk: bool,
    file: Option<std::fs::File>,
    writer: Option<BufWriter<tokio::fs::File>>,
    flushed: bool,
    frozen: Option<Arc<std::fs::File>>,
    captured: usize,
    truncated: bool,
    cancelled: bool,
    total_seen: usize,
}

impl BodyCapture {
    pub(crate) fn new(limit: Option<usize>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BodyCaptureState {
                bytes: BytesMut::new(),
                disk: false,
                file: None,
                writer: None,
                flushed: true,
                frozen: None,
                captured: 0,
                truncated: false,
                cancelled: false,
                total_seen: 0,
            })),
            limit,
            completion: None,
        }
    }

    /// Let a disconnected client's capture finish in the background.
    pub(crate) fn with_completion(mut self, completion: Option<CaptureCompletion>) -> Self {
        self.completion = completion;
        self
    }

    pub(crate) async fn on_disk(limit: Option<usize>, directory: &std::path::Path) -> Self {
        let capture = Self::new(limit);
        let directory = directory.to_path_buf();
        // Creating and cloning a file can block on filesystem metadata. Keep
        // both operations off the executor that services network connections.
        let opened = tokio::task::spawn_blocking(move || {
            let file = tempfile::tempfile_in(directory)?;
            let writer = file.try_clone()?;
            Ok::<_, std::io::Error>((file, writer))
        })
        .await;
        {
            let mut state = capture
                .inner
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.disk = true;
            match opened {
                Ok(Ok((file, writer))) => {
                    let mut writer = tokio::fs::File::from_std(writer);
                    // Bound both Tokio buffering layers, including unusually
                    // large upstream frames, and apply backpressure per frame.
                    writer.set_max_buf_size(CAPTURE_BUFFER_SIZE);
                    state.file = Some(file);
                    state.writer = Some(BufWriter::with_capacity(CAPTURE_BUFFER_SIZE, writer));
                }
                error => {
                    tracing::warn!(?error, "Unable to spool response capture");
                    state.truncated = true;
                }
            }
        }
        capture
    }

    pub(crate) fn append(&self, chunk: &Bytes) {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        state.total_seen = state.total_seen.saturating_add(chunk.len());

        // Request prefixes retain their existing bounded memory capture. Disk
        // responses only record observed length here; poll_append provides
        // backpressure before this frame is passed to the client.
        if state.disk {
            return;
        }
        let remaining = self
            .limit
            .unwrap_or(usize::MAX)
            .saturating_sub(state.captured);
        let keep = remaining.min(chunk.len());
        state.bytes.extend_from_slice(&chunk[..keep]);
        state.captured += keep;
        if chunk.len() > remaining {
            state.truncated = true;
        }
    }

    fn poll_append(&self, cx: &mut Context<'_>, chunk: &Bytes, offset: &mut usize) -> Poll<()> {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if !state.disk {
            return Poll::Ready(());
        }
        while *offset < chunk.len() {
            let remaining = self
                .limit
                .unwrap_or(usize::MAX)
                .saturating_sub(state.captured);
            let keep = remaining.min(chunk.len() - *offset);
            if keep == 0 {
                state.truncated = true;
                return Poll::Ready(());
            }
            let Some(writer) = state.writer.as_mut() else {
                // A failed spool must not turn into an unbounded memory buffer.
                return Poll::Ready(());
            };
            let written = match Pin::new(writer).poll_write(cx, &chunk[*offset..*offset + keep]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(written)) if written != 0 => written,
                Poll::Ready(result) => {
                    tracing::warn!(?result, "Response capture write failed");
                    state.truncated = true;
                    state.writer = None;
                    state.file = None;
                    state.flushed = true;
                    return Poll::Ready(());
                }
            };
            state.flushed = false;
            state.captured += written;
            *offset += written;
        }
        Poll::Ready(())
    }

    fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if state.flushed {
            return Poll::Ready(());
        }
        if let Some(writer) = state.writer.as_mut() {
            match Pin::new(writer).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    tracing::warn!(%error, "Response capture flush failed");
                    state.truncated = true;
                    state.writer = None;
                    state.file = None;
                }
            }
        }
        state.flushed = true;
        Poll::Ready(())
    }

    fn is_truncated(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .truncated
    }

    fn mark_truncated(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .truncated = true;
    }

    pub(crate) fn snapshot(&self) -> BodySnapshot {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if state.disk && state.frozen.is_none() {
            // Only a complete, flushed file may leave the capture. Truncation
            // here describes the file; the event's separate preview is empty.
            debug_assert!(state.flushed);
            state.writer = None;
            if !state.truncated && state.captured == state.total_seen {
                if let Some(mut file) = state.file.take() {
                    // The cloned writer shares this cursor. Rewind only after
                    // its final flush so consumers can read from byte zero.
                    match file.rewind() {
                        Ok(()) => state.frozen = Some(Arc::new(file)),
                        Err(error) => {
                            tracing::warn!(%error, "Unable to rewind response capture");
                            state.truncated = true;
                        }
                    }
                }
            } else {
                state.file = None;
            }
        }
        BodySnapshot {
            bytes: Bytes::copy_from_slice(&state.bytes),
            file: state.frozen.clone(),
            truncated: state.truncated || (state.disk && state.total_seen != 0),
            cancelled: state.cancelled,
            total_seen: state.total_seen,
        }
    }
}

struct CaptureBody<F: FnOnce() + Send + Unpin + 'static> {
    inner: ProxyBody,
    capture: BodyCapture,
    on_complete: Option<F>,
    pending: Option<BodyResult>,
    offset: usize,
    ending: bool,
    draining: bool,
}

impl<F: FnOnce() + Send + Unpin + 'static> CaptureBody<F> {
    fn complete(&mut self) {
        if let Some(on_complete) = self.on_complete.take() {
            on_complete();
        }
    }
}

impl<F> Stream for CaptureBody<F>
where
    F: FnOnce() + Send + Unpin + 'static,
{
    type Item = BodyResult;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.pending.is_none() && !this.ending {
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let BodyFrame::Data(data) = &frame {
                        this.capture.append(data);
                    }
                    this.pending = Some(Ok(frame));
                    this.offset = 0;
                }
                Poll::Ready(Some(Err(error))) => {
                    this.capture.mark_truncated();
                    this.pending = Some(Err(error));
                    this.ending = true;
                }
                Poll::Ready(None) => this.ending = true,
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Some(Ok(BodyFrame::Data(data))) = &this.pending {
            std::task::ready!(this.capture.poll_append(cx, data, &mut this.offset));
        }
        // A fixed-length serializer may drop the stream immediately after its
        // last DATA frame, without polling EOF. Flush before returning that
        // frame (or trailers) so a complete response never snapshots pending IO.
        let observed = this
            .capture
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .total_seen as u64;
        if this.ending
            || this.inner.exact_length() == Some(observed)
            || matches!(&this.pending, Some(Ok(BodyFrame::Trailers(_))))
        {
            std::task::ready!(this.capture.poll_flush(cx));
        }
        if this.ending {
            this.complete();
        }
        Poll::Ready(this.pending.take())
    }
}

impl<F: FnOnce() + Send + Unpin + 'static> Drop for CaptureBody<F> {
    fn drop(&mut self) {
        if self.on_complete.is_none() {
            return;
        }
        let (finish_capture, client_incomplete) = {
            let state = self
                .capture
                .inner
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            // A pending frame was read from the origin but not delivered. Its
            // length cannot prove client completion, even if it was the last.
            let client_incomplete = self.pending.is_some()
                || self.inner.may_have_trailers()
                || self.inner.exact_length() != Some(state.total_seen as u64);
            let finish_capture = !self.draining
                && state.disk
                && !state.truncated
                && state.file.is_some()
                && self.inner.exact_length().is_some_and(|length| {
                    self.capture
                        .limit
                        .is_none_or(|limit| length <= limit as u64)
                        && (state.total_seen < length as usize
                            || self.pending.is_some()
                            || !state.flushed)
                });
            (finish_capture, client_incomplete)
        };
        let completion = self
            .capture
            .completion
            .as_ref()
            .filter(|_| finish_capture)
            .and_then(|completion| {
                let permit = Arc::clone(&completion.permits).try_acquire_owned().ok()?;
                Some((permit, completion.timeout))
            });
        if let Some((permit, timeout)) = completion {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                // The completed file describes the origin response, not what
                // the client received. Record the disconnect before draining
                // so the completion event still reports it.
                if client_incomplete {
                    self.capture
                        .inner
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .cancelled = true;
                }
                // Transfer the existing stream, partial frame and writer rather
                // than fetching again or buffering the remainder. Only known-size
                // bodies within the capture limit qualify; open-ended streams keep
                // ordinary cancellation. A timeout, or a capture that can no
                // longer be published, drops this body once, without
                // recursively scheduling another completion attempt.
                let mut body = Self {
                    inner: std::mem::replace(&mut self.inner, ProxyBody::empty()),
                    capture: self.capture.clone(),
                    on_complete: self.on_complete.take(),
                    pending: self.pending.take(),
                    offset: self.offset,
                    ending: self.ending,
                    draining: true,
                };
                runtime.spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(timeout, async {
                        while let Some(frame) = body.next().await {
                            if frame.is_err() || body.capture.is_truncated() {
                                break;
                            }
                        }
                    })
                    .await;
                });
                return;
            }
        }
        {
            let mut state = self
                .capture
                .inner
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if client_incomplete {
                state.truncated = true;
                // An upstream body error is distinct from a consumer dropping
                // the stream, unless the consumer already left before a
                // background completion attempt.
                state.cancelled |= !matches!(&self.pending, Some(Err(_)));
            }
            if !state.flushed {
                // Cancelled captures cannot be published. Discard buffered
                // bytes instead of spawning a flush task for every disconnect.
                // An already-running Tokio file write owns its descriptor until
                // it finishes; no completion event receives that partial file.
                state.truncated = true;
                state.writer = None;
                state.file = None;
                state.flushed = true;
            }
        }
        self.complete();
    }
}

pub(crate) fn capture<F>(body: ProxyBody, capture: BodyCapture, on_complete: F) -> ProxyBody
where
    F: FnOnce() + Send + Unpin + 'static,
{
    let exact_length = body.exact_length();
    let may_have_trailers = body.may_have_trailers();
    let body = ProxyBody::new(CaptureBody {
        inner: body,
        capture,
        on_complete: Some(on_complete),
        pending: None,
        offset: 0,
        ending: false,
        draining: false,
    })
    .with_trailer_hint(may_have_trailers);
    match exact_length {
        Some(length) => body.with_exact_length(length),
        None => body,
    }
}

struct PrefixBody {
    prefixes: VecDeque<BodyResult>,
    inner: ProxyBody,
}

impl Stream for PrefixBody {
    type Item = BodyResult;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(prefix) = self.prefixes.pop_front() {
            return Poll::Ready(Some(prefix));
        }
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub(crate) fn prefix<I>(prefixes: I, body: ProxyBody) -> ProxyBody
where
    I: IntoIterator<Item = BodyFrame>,
{
    ProxyBody::new(PrefixBody {
        prefixes: prefixes.into_iter().map(Ok).collect(),
        inner: body,
    })
}

/// Create a body from the given bytes.
pub fn full(bytes: Bytes) -> ProxyBody {
    ProxyBody::full(bytes)
}

pub(crate) fn collected(body: CollectedBody) -> ProxyBody {
    let mut frames = Vec::with_capacity(2);
    if !body.data.is_empty() {
        frames.push(Ok(BodyFrame::Data(body.data)));
    }
    if let Some(trailers) = body.trailers {
        frames.push(Ok(BodyFrame::Trailers(trailers)));
    }
    ProxyBody::from_frames(frames)
}

/// Create an empty body.
#[must_use]
pub fn empty() -> ProxyBody {
    ProxyBody::empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxyapi_models::HeaderBlock;
    use std::io::Read as _;
    use tokio::io::AsyncReadExt as _;

    async fn lockfile_body() -> ProxyBody {
        let file = tokio::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock"))
            .await
            .unwrap();
        let length = file.metadata().await.unwrap().len();
        ProxyBody::new(futures_util::stream::try_unfold(
            file,
            |mut file| async move {
                let mut bytes = vec![0; 8192];
                let count = file.read(&mut bytes).await.map_err(|error| {
                    proxelar_proto::ProtocolError::new(
                        proxelar_proto::ErrorKind::Io,
                        error.to_string(),
                    )
                })?;
                if count == 0 {
                    return Ok(None);
                }
                bytes.truncate(count);
                Ok(Some((BodyFrame::Data(bytes.into()), file)))
            },
        ))
        .with_exact_length(length)
        .with_trailer_hint(false)
    }

    #[tokio::test]
    async fn disk_capture_flushes_complete_files_and_omits_incomplete_files() {
        let directory = tempfile::tempdir().unwrap();
        let expected =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        assert!(expected.len() > CAPTURE_BUFFER_SIZE);
        for limit in [None, Some(expected.len()), Some(7), Some(0)] {
            let state = BodyCapture::on_disk(limit, directory.path()).await;
            let mut body = capture(lockfile_body().await, state.clone(), || {});
            let mut observed = 0;
            while let Some(frame) = body.next().await {
                let BodyFrame::Data(bytes) = frame.unwrap() else {
                    panic!("unexpected trailers");
                };
                assert_eq!(bytes.as_ref(), &expected[observed..observed + bytes.len()]);
                observed += bytes.len();
            }
            assert_eq!(observed, expected.len());
            let snapshot = state.snapshot();
            assert!(snapshot.bytes.is_empty());
            assert!(snapshot.truncated);
            assert!(!snapshot.cancelled);
            assert_eq!(snapshot.total_seen, expected.len());
            if limit.is_none_or(|limit| limit >= expected.len()) {
                let file = snapshot.file.unwrap();
                let mut captured = Vec::new();
                // No seek here: a published capture must already be rewound.
                (&*file).read_to_end(&mut captured).unwrap();
                assert_eq!(captured, expected);
            } else {
                assert!(snapshot.file.is_none());
            }
        }
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    fn completion() -> CaptureCompletion {
        CaptureCompletion::new(64, std::time::Duration::from_secs(30))
    }

    /// A body declaring `length` bytes that yields `frames` in order. `None`
    /// stalls like an origin that stopped sending.
    fn scripted_body(frames: Vec<Option<BodyResult>>, length: u64) -> ProxyBody {
        let stream = futures_util::stream::unfold(frames.into_iter(), |mut frames| async move {
            match frames.next() {
                Some(Some(frame)) => Some((frame, frames)),
                Some(None) => std::future::pending().await,
                None => None,
            }
        });
        ProxyBody::new(Box::pin(stream))
            .with_exact_length(length)
            .with_trailer_hint(false)
    }

    fn data(length: usize) -> Option<BodyResult> {
        Some(Ok(BodyFrame::Data(vec![7; length].into())))
    }

    /// Reads one frame of a disk-captured body, disconnects, and returns the
    /// capture once its completion ran.
    async fn disconnect_after_first_frame(
        frames: Vec<Option<BodyResult>>,
        limit: Option<usize>,
        completion: Option<CaptureCompletion>,
    ) -> BodySnapshot {
        let directory = tempfile::tempdir().unwrap();
        let state = BodyCapture::on_disk(limit, directory.path())
            .await
            .with_completion(completion);
        let (done, completed) = tokio::sync::oneshot::channel();
        let mut body = capture(scripted_body(frames, 100), state.clone(), move || {
            let _ = done.send(());
        });
        assert!(matches!(body.next().await, Some(Ok(BodyFrame::Data(_)))));
        drop(body);
        tokio::time::timeout(std::time::Duration::from_secs(5), completed)
            .await
            .expect("a disconnected capture must still complete")
            .unwrap();
        state.snapshot()
    }

    #[tokio::test]
    async fn disconnected_disk_capture_finishes_only_within_its_completion_policy() {
        let rest = || vec![data(10), data(90)];

        // Without a policy the origin transfer ends with the client.
        let snapshot = disconnect_after_first_frame(rest(), Some(1000), None).await;
        assert!(snapshot.cancelled);
        assert!(snapshot.file.is_none());
        assert_eq!(snapshot.total_seen, 10);

        // With one, a known length completes, with or without a capture limit.
        for limit in [Some(1000), None] {
            let snapshot = disconnect_after_first_frame(rest(), limit, Some(completion())).await;
            assert!(snapshot.cancelled);
            assert_eq!(snapshot.total_seen, 100);
            let mut bytes = Vec::new();
            (&*snapshot.file.unwrap()).read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, [7; 100]);
        }

        // An origin that fails or stalls after the client left publishes nothing.
        let failure = Some(Err(proxelar_proto::ProtocolError::new(
            proxelar_proto::ErrorKind::Io,
            "origin reset",
        )));
        let snapshot =
            disconnect_after_first_frame(vec![data(10), failure], Some(1000), Some(completion()))
                .await;
        assert!(snapshot.cancelled);
        assert!(snapshot.file.is_none());
        let brief = CaptureCompletion::new(64, std::time::Duration::from_millis(50));
        let snapshot =
            disconnect_after_first_frame(vec![data(10), None], Some(1000), Some(brief)).await;
        assert!(snapshot.cancelled);
        assert!(snapshot.file.is_none());

        // Clones share the limit: while one capture is finishing, the next
        // disconnect is discarded at once.
        let single = CaptureCompletion::new(1, std::time::Duration::from_secs(60));
        let directory = tempfile::tempdir().unwrap();
        let stalled = BodyCapture::on_disk(Some(1000), directory.path())
            .await
            .with_completion(Some(single.clone()));
        let mut body = capture(scripted_body(vec![data(10), None], 100), stalled, || {});
        assert!(matches!(body.next().await, Some(Ok(BodyFrame::Data(_)))));
        drop(body);
        let snapshot = disconnect_after_first_frame(rest(), Some(1000), Some(single)).await;
        assert!(snapshot.cancelled);
        assert!(snapshot.file.is_none());
        assert_eq!(snapshot.total_seen, 10);
    }

    #[tokio::test]
    async fn finite_disk_capture_finishes_after_reader_disconnects() {
        let directory = tempfile::tempdir().unwrap();
        let expected =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        // Both cases read a real file. Only a response that fits the configured
        // disk limit may retain its stream after the consumer disconnects.
        for limit in [expected.len(), expected.len() - 1] {
            let state = BodyCapture::on_disk(Some(limit), directory.path())
                .await
                .with_completion(Some(completion()));
            let (done, completed) = tokio::sync::oneshot::channel();
            let mut body = capture(lockfile_body().await, state.clone(), move || {
                let _ = done.send(());
            });
            assert!(matches!(body.next().await, Some(Ok(BodyFrame::Data(_)))));
            drop(body);
            tokio::time::timeout(std::time::Duration::from_secs(2), completed)
                .await
                .unwrap()
                .unwrap();
            let snapshot = state.snapshot();
            assert!(snapshot.bytes.is_empty());
            // The client left early in both cases, even when the file is complete.
            assert!(snapshot.cancelled);
            if limit == expected.len() {
                let mut bytes = Vec::new();
                (&*snapshot.file.unwrap()).read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes, expected);
                assert_eq!(snapshot.total_seen, expected.len());
            } else {
                assert!(snapshot.file.is_none());
                assert!(snapshot.total_seen < expected.len());
            }
        }
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn cancelled_disk_capture_discards_buffered_bytes_and_failed_creation_keeps_streaming() {
        let directory = tempfile::tempdir().unwrap();
        let state = BodyCapture::on_disk(None, directory.path()).await;
        let mut body = capture(lockfile_body().await, state.clone(), || {});
        assert!(matches!(body.next().await, Some(Ok(BodyFrame::Data(_)))));
        drop(body);
        let snapshot = state.snapshot();
        assert!(snapshot.file.is_none());
        assert!(snapshot.bytes.is_empty());
        assert!(snapshot.truncated);
        assert!(snapshot.cancelled);
        assert_eq!(snapshot.total_seen, 8192);

        let state = BodyCapture::on_disk(None, &directory.path().join("missing")).await;
        let mut body = capture(lockfile_body().await, state.clone(), || {});
        let mut count = 0;
        while let Some(frame) = body.next().await {
            if let BodyFrame::Data(bytes) = frame.unwrap() {
                count += bytes.len();
            }
        }
        let snapshot = state.snapshot();
        assert!(snapshot.file.is_none());
        assert!(snapshot.bytes.is_empty());
        assert!(snapshot.truncated);
        assert!(!snapshot.cancelled);
        assert_eq!(snapshot.total_seen, count);
        assert!(count > CAPTURE_BUFFER_SIZE);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn full_body_collects_without_transport_types() {
        let collected = full(Bytes::from_static(b"hello")).collect().await.unwrap();
        assert_eq!(collected.data, Bytes::from_static(b"hello"));
        assert_eq!(collected.trailers, None);
    }

    #[tokio::test]
    async fn capture_preserves_trailers() {
        let trailers = HeaderBlock::new();
        let body = ProxyBody::from_frames([
            Ok(BodyFrame::Data(Bytes::from_static(b"data"))),
            Ok(BodyFrame::Trailers(trailers.clone())),
        ]);
        let capture_state = BodyCapture::new(None);
        let output = capture(body, capture_state.clone(), || {})
            .collect()
            .await
            .unwrap();
        assert_eq!(output.data, Bytes::from_static(b"data"));
        assert_eq!(output.trailers, Some(trailers));
        assert_eq!(capture_state.snapshot().bytes, Bytes::from_static(b"data"));
    }
}
