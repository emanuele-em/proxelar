use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxyapi::{
    Proxy, ProxyConfig, ProxyEvent, ProxyMode, UpstreamTlsConfig, DEFAULT_BODY_CAPTURE_LIMIT,
};
use proxyapi_models::ProxiedRequest;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

mod support;
use support::isolated_loopback_addr;

const EVENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[tokio::test]
async fn forward_proxy_relays_204_with_zero_content_length_without_the_field() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_raw_response_server(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Origin: raw\r\n\r\n",
    )
    .await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let raw_response = send_raw_request(
        proxy_addr,
        format!(
            "GET http://{upstream_addr}/empty HTTP/1.1\r\n\
             Host: {upstream_addr}\r\n\
             Connection: close\r\n\
             \r\n"
        ),
    )
    .await;

    assert!(
        raw_response.starts_with("HTTP/1.1 204 No Content\r\n"),
        "unexpected response:\n{raw_response}"
    );
    assert_response_header(&raw_response, "x-origin", "raw");
    assert!(
        !raw_response.to_ascii_lowercase().contains("content-length"),
        "204 response must not carry Content-Length:\n{raw_response}"
    );
    assert!(raw_response.ends_with("\r\n\r\n"), "{raw_response}");
    let ProxyEvent::RequestComplete { response, .. } = recv_request_complete(&mut event_rx).await
    else {
        panic!("expected RequestComplete event");
    };
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    assert!(response.body().is_empty());

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

async fn start_raw_response_server(
    response: &'static [u8],
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        tokio::select! {
            result = listener.accept() => {
                let Ok((mut stream, _)) = result else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let _ = stream.write_all(response).await;
                let _ = stream.shutdown().await;
            }
            _ = &mut shutdown_rx => {}
        }
    });

    (addr, shutdown_tx)
}

#[tokio::test]
async fn interrupted_streaming_upload_closes_the_origin_connection() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let (event_tx, mut event_rx) = mpsc::channel(100);
    let intercept = proxyapi::InterceptConfig::new();
    intercept.set_enabled(true);
    let proxy = Proxy::new(ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: directory.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept.clone()),
        body_capture_limit: Some(1024),
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    });
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(proxy.start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(addr).await.unwrap();

    // Send only part of the declared body, then end the upload below.
    let prefix: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(format!(
        "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        prefix.len() * 2,
    ).as_bytes()).await.unwrap();
    client.write_all(&prefix).await.unwrap();
    let ProxyEvent::RequestIntercepted { id, request } =
        tokio::time::timeout(EVENT_TIMEOUT, event_rx.recv())
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("expected intercepted upload");
    };
    assert_eq!(request.body().as_ref(), &prefix[..1024]);
    assert!(request.body_metadata().truncated);
    assert!(intercept.resolve(id, proxyapi::InterceptDecision::Forward));

    let (mut upstream, _) = tokio::time::timeout(EVENT_TIMEOUT, origin.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(read_headers(&mut upstream)
        .await
        .starts_with("POST /upload HTTP/1.1"));
    // Wait for upload bytes to reach the origin before closing the client. This
    // exercises the streaming path rather than rejecting a buffered prefix.
    let mut first = [0u8; 1];
    tokio::time::timeout(EVENT_TIMEOUT, upstream.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    client.shutdown().await.unwrap();
    let mut remaining = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        upstream.read_to_end(&mut remaining),
    )
    .await
    .expect("failed upload left the origin waiting for response headers")
    .unwrap();
    assert!(remaining.len() >= prefix.len() - 1);
    let response = read_to_string_until_eof(&mut client).await;
    assert!(
        response.starts_with("HTTP/1.1 502 Bad Gateway"),
        "{response}"
    );
    let ProxyEvent::RequestComplete {
        request, response, ..
    } = recv_request_complete(&mut event_rx).await
    else {
        unreachable!()
    };
    assert!(request.body_metadata().truncated);
    assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn native_interception_reads_policy_for_requests_and_replays() {
    use proxyapi::{InterceptConfig, InterceptDecision};
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };

    let _ = rustls::crypto::ring::default_provider().install_default();
    let (origin, origin_shutdown) = start_upstream_server().await;
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let policy = directory.path().join("allowed-method");
    tokio::fs::write(&policy, "GET").await.unwrap();
    let last_id = Arc::new(AtomicU64::new(0));
    let observed_id = last_id.clone();
    let intercept = InterceptConfig::with_handler(move |id, request| {
        let policy = policy.clone();
        let observed_id = observed_id.clone();
        async move {
            let allowed = tokio::fs::read_to_string(policy).await.unwrap();
            observed_id.store(id, Ordering::SeqCst);
            if request.method().as_str() == allowed {
                InterceptDecision::Forward
            } else {
                InterceptDecision::Block {
                    status: 403,
                    body: Bytes::from_static(b"blocked by policy"),
                }
            }
        }
    });
    assert!(intercept.is_enabled());
    let (events, mut receiver) = mpsc::channel(10);
    let (replay_tx, replay_rx) = mpsc::channel(1);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx: events,
        ca_dir: directory.path().join("ca"),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept.clone()),
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: Some(replay_rx),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(Proxy::new(config).start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(addr).await.unwrap();
    for (method, status, body) in [
        ("GET", 200, "forward response"),
        ("POST", 403, "blocked by policy"),
    ] {
        let response = send_raw_request(addr, format!("{method} http://{origin}/policy HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
        // A blocked request is the policy's answer, not a proxy failure.
        assert!(
            !response
                .to_ascii_lowercase()
                .contains("x-proxelar-proxy-error"),
            "{response}"
        );
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
        assert!(response.ends_with(body), "{response}");
        let ProxyEvent::RequestComplete { id, response, .. } =
            recv_request_complete(&mut receiver).await
        else {
            unreachable!();
        };
        assert_eq!(id, last_id.load(Ordering::SeqCst));
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(intercept.pending_count(), 0);
    }
    replay_tx
        .send(ProxiedRequest::new(
            http::Method::GET,
            format!("http://{origin}/replay-policy").parse().unwrap(),
            http::Version::HTTP_11,
            proxyapi_models::HeaderBlock::new(),
            Bytes::new(),
            0,
        ))
        .await
        .unwrap();
    let ProxyEvent::RequestComplete { id, response, .. } =
        recv_request_complete(&mut receiver).await
    else {
        unreachable!();
    };
    assert_eq!(id, last_id.load(Ordering::SeqCst));
    assert_eq!(response.body().as_ref(), b"forward response");
    intercept.set_enabled(false);
    let response = send_raw_request(addr, format!("POST http://{origin}/disabled HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(last_id.load(Ordering::SeqCst), id);
    shutdown_tx.send(()).unwrap();
    origin_shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn h2_reset_drops_pending_native_interception_io() {
    use proxyapi::{InterceptConfig, InterceptDecision};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let lookup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lookup_addr = lookup.local_addr().unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let (events, mut receiver) = mpsc::channel(10);
    let intercept = InterceptConfig::with_handler(move |id, _| async move {
        let mut stream = TcpStream::connect(lookup_addr).await.unwrap();
        stream.write_u64(id).await.unwrap();
        let _ = stream.read_u8().await;
        InterceptDecision::Forward
    });
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx: events,
        ca_dir: directory.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept),
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(Proxy::new(config).start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(addr).await.unwrap();
    let mut client = connect_h2(addr).await;
    let response = client.send_request(
        Request::builder()
            .uri(format!(
                "http://{}/pending-policy",
                origin.local_addr().unwrap()
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    let (mut policy_peer, _) = tokio::time::timeout(EVENT_TIMEOUT, lookup.accept())
        .await
        .unwrap()
        .unwrap();
    let id = policy_peer.read_u64().await.unwrap();
    drop(response);
    // A real reset must release the callback's socket while its policy server
    // is still waiting, rather than leave a detached lookup task running.
    tokio::time::timeout(EVENT_TIMEOUT, async {
        let mut byte = [0; 1];
        tokio::select! {
            read = policy_peer.read(&mut byte) => assert_eq!(read.unwrap(), 0),
            _ = origin.accept() => panic!("cancelled policy lookup reached the origin"),
        }
    })
    .await
    .unwrap();
    let ProxyEvent::RequestComplete {
        id: completed,
        cancelled,
        response,
        ..
    } = recv_request_complete(&mut receiver).await
    else {
        unreachable!();
    };
    assert_eq!(completed, id);
    assert!(cancelled);
    assert!(response.body_metadata().truncated);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

async fn streamed_fixture(path: impl AsRef<std::path::Path>) -> proxyapi::ProxyBody {
    let file = tokio::fs::File::open(path).await.unwrap();
    let length = file.metadata().await.unwrap().len();
    proxyapi::ProxyBody::new(futures_util::stream::try_unfold(
        file,
        |mut file| async move {
            let mut bytes = vec![0; 8192];
            let count = file.read(&mut bytes).await.map_err(|error| {
                proxelar_proto::ProtocolError::new(proxelar_proto::ErrorKind::Io, error.to_string())
            })?;
            if count == 0 {
                return Ok(None);
            }
            bytes.truncate(count);
            Ok(Some((proxelar_proto::BodyFrame::Data(bytes.into()), file)))
        },
    ))
    .with_exact_length(length)
    .with_trailer_hint(false)
}

#[tokio::test]
async fn intercepted_responses_preserve_headers_and_stream_files_without_recapture() {
    use proxyapi::{InterceptConfig, InterceptDecision};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let spool = directory.path().join("spool");
    std::fs::create_dir(&spool).unwrap();
    let (events, mut receiver) = mpsc::channel(10);
    let (replay_tx, replay_rx) = mpsc::channel(1);
    let intercept = InterceptConfig::new();
    intercept.set_enabled(true);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx: events,
        ca_dir: directory.path().join("ca"),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept.clone()),
        body_capture_limit: None,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: Some(replay_rx),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(
        Proxy::new(config)
            .with_body_capture_directory(Some(spool.clone()))
            .start(async {
                shutdown_rx.await.ok();
            }),
    );
    wait_for_tcp(addr).await.unwrap();
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock");
    let original = std::fs::read(fixture).unwrap();
    for streamed in [false, true] {
        for status in [201, 42, 103] {
            let client = tokio::spawn(send_raw_request(addr, format!("GET http://{origin_addr}/saved HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n")));
            let ProxyEvent::RequestIntercepted { id, .. } =
                tokio::time::timeout(EVENT_TIMEOUT, receiver.recv())
                    .await
                    .unwrap()
                    .unwrap()
            else {
                panic!("expected interception");
            };
            let mut headers = proxyapi_models::HeaderBlock::new();
            headers.add("Content-Type", "text/plain").unwrap();
            headers.add("X-Order", "first").unwrap();
            headers.add("Set-Cookie", "a=1").unwrap();
            headers.add("X-Order", "last").unwrap();
            headers.add("Set-Cookie", "b=2").unwrap();
            let decision = if streamed {
                InterceptDecision::RespondStream {
                    status,
                    headers,
                    body: streamed_fixture(fixture).await,
                }
            } else {
                InterceptDecision::Respond {
                    status,
                    headers,
                    body: Bytes::copy_from_slice(&original),
                }
            };
            assert!(intercept.resolve(id, decision));
            let raw = tokio::time::timeout(EVENT_TIMEOUT, async {
                tokio::select! {
                    result = client => result.unwrap(),
                    _ = origin.accept() => panic!("synthetic response reached the origin"),
                }
            })
            .await
            .unwrap();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            let ProxyEvent::RequestComplete {
                id: completed,
                response,
                body_file,
                cancelled,
                ..
            } = recv_request_complete(&mut receiver).await
            else {
                unreachable!();
            };
            assert_eq!(completed, id);
            assert!(!cancelled);
            assert!(body_file.is_none());
            if status != 201 {
                assert!(head.starts_with("HTTP/1.1 502"), "{head}");
                assert_eq!(body, "Invalid intercepted response status");
            } else {
                assert!(head.starts_with("HTTP/1.1 201"), "{head}");
                assert_eq!(body.as_bytes(), original);
                let names = response
                    .headers()
                    .iter()
                    .map(|field| (field.name(), field.value()))
                    .collect::<Vec<_>>();
                assert!(names.windows(4).any(|fields| fields
                    == [
                        (&b"X-Order"[..], &b"first"[..]),
                        (&b"Set-Cookie"[..], &b"a=1"[..]),
                        (&b"X-Order"[..], &b"last"[..]),
                        (&b"Set-Cookie"[..], &b"b=2"[..])
                    ]));
                assert_eq!(response.body_metadata().total_seen, original.len());
                assert_eq!(response.body_metadata().truncated, streamed);
                if streamed {
                    assert!(response.body().is_empty());
                } else {
                    assert_eq!(response.body().as_ref(), original);
                }
            }
        }
    }
    replay_tx
        .send(ProxiedRequest::new(
            http::Method::GET,
            format!("http://{origin_addr}/replay-saved")
                .parse()
                .unwrap(),
            http::Version::HTTP_11,
            proxyapi_models::HeaderBlock::new(),
            Bytes::new(),
            0,
        ))
        .await
        .unwrap();
    let ProxyEvent::RequestIntercepted { id, .. } =
        tokio::time::timeout(EVENT_TIMEOUT, receiver.recv())
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("expected replay interception");
    };
    assert!(intercept.resolve(
        id,
        InterceptDecision::RespondStream {
            status: 200,
            headers: proxyapi_models::HeaderBlock::new(),
            body: streamed_fixture(fixture).await
        }
    ));
    let ProxyEvent::RequestComplete {
        id: completed,
        response,
        body_file,
        cancelled,
        ..
    } = recv_request_complete(&mut receiver).await
    else {
        unreachable!();
    };
    assert_eq!(completed, id);
    assert!(!cancelled);
    assert!(body_file.is_none());
    assert!(response.body().is_empty());
    assert_eq!(response.body_metadata().total_seen, original.len());
    assert!(response.body_metadata().truncated);
    assert_eq!(std::fs::read_dir(spool).unwrap().count(), 0);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn h2_reset_of_intercepted_file_stream_emits_cancelled_completion() {
    use proxyapi::{InterceptConfig, InterceptDecision};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let (events, mut receiver) = mpsc::channel(10);
    let intercept = InterceptConfig::new();
    intercept.set_enabled(true);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx: events,
        ca_dir: directory.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept.clone()),
        body_capture_limit: None,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(Proxy::new(config).start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(addr).await.unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1024)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = client.send_request(
        Request::builder()
            .uri(format!(
                "http://{}/large-saved",
                origin.local_addr().unwrap()
            ))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    let ProxyEvent::RequestIntercepted { id, .. } =
        tokio::time::timeout(EVENT_TIMEOUT, receiver.recv())
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("expected interception");
    };
    // Far larger than the HTTP/2 windows and proxy buffers, so the stream
    // is still being read when the client resets it.
    let fixture = directory.path().join("large-saved");
    std::fs::write(&fixture, vec![b'x'; 9 * 1024 * 1024]).unwrap();
    let length = std::fs::metadata(&fixture).unwrap().len();
    assert!(intercept.resolve(
        id,
        InterceptDecision::RespondStream {
            status: 200,
            headers: proxyapi_models::HeaderBlock::new(),
            body: streamed_fixture(&fixture).await
        }
    ));
    let mut body = tokio::time::timeout(EVENT_TIMEOUT, response)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(!frame.is_empty());
    drop(body);
    let ProxyEvent::RequestComplete {
        id: completed,
        response,
        body_file,
        cancelled,
        ..
    } = recv_request_complete(&mut receiver).await
    else {
        unreachable!();
    };
    assert_eq!(completed, id);
    assert!(cancelled);
    assert!(body_file.is_none());
    assert!(response.body().is_empty());
    assert!(response.body_metadata().truncated);
    assert!(response.body_metadata().total_seen >= frame.len());
    assert!((response.body_metadata().total_seen as u64) < length);
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn map_local_streams_get_and_reports_head_length_with_capped_capture() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let mapped = directory.path().join("mapped");
    std::fs::create_dir(&mapped).unwrap();
    // Several read buffers long, so the client receives the file in pieces.
    let contents = (0..300_000)
        .map(|index: usize| char::from(b'a' + (index % 26) as u8))
        .collect::<String>();
    std::fs::write(mapped.join("asset.txt"), &contents).unwrap();
    let mut rules = proxyapi::RouteRules::default();
    rules.map_local("http://mapped.test/", &mapped).unwrap();
    let (events, mut receiver) = mpsc::channel(10);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx: events,
        ca_dir: directory.path().join("ca"),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: Some(16),
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(
        Proxy::new(config)
            .with_route_rules(std::sync::Arc::new(rules))
            .start(async {
                shutdown_rx.await.ok();
            }),
    );
    wait_for_tcp(addr).await.unwrap();

    for method in ["GET", "HEAD"] {
        let raw = send_raw_request(
            addr,
            format!(
                "{method} http://mapped.test/asset.txt HTTP/1.1\r\nHost: mapped.test\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_response_header(&raw, "content-length", &contents.len().to_string());
        assert_response_header(&raw, "content-type", "text/plain; charset=utf-8");
        let ProxyEvent::RequestComplete {
            response,
            cancelled,
            ..
        } = recv_request_complete(&mut receiver).await
        else {
            unreachable!();
        };
        assert!(!cancelled);
        if method == "GET" {
            assert_eq!(body, contents);
            // The capture keeps the configured preview, not the whole file.
            assert_eq!(response.body().as_ref(), &contents.as_bytes()[..16]);
            assert!(response.body_metadata().truncated);
            assert_eq!(response.body_metadata().total_seen, contents.len());
        } else {
            assert!(body.is_empty());
            assert!(response.body().is_empty());
        }
    }
    shutdown_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn disk_capture_emits_complete_file_and_saves_an_honest_session_preview() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let addr = isolated_loopback_addr();
    let directory = tempfile::tempdir().unwrap();
    let (event_tx, mut event_rx) = mpsc::channel(100);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: directory.path().join("ca"),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: None,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let proxy =
        Proxy::new(config).with_body_capture_directory(Some(directory.path().to_path_buf()));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(proxy.start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(addr).await.unwrap();
    let response = send_raw_request(addr, format!(
        "GET http://{upstream_addr}/disk HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    )).await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("forward response"), "{response}");
    let event = recv_request_complete(&mut event_rx).await;
    let ProxyEvent::RequestComplete {
        response,
        body_file,
        cancelled,
        ..
    } = &event
    else {
        unreachable!();
    };
    assert!(!cancelled);
    assert!(response.body().is_empty());
    assert!(response.body_metadata().truncated);
    assert_eq!(response.body_metadata().total_seen, 16);
    let mut file = body_file.as_deref().expect("complete disk capture");
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
    assert_eq!(bytes, b"forward response");

    let serialized = serde_json::to_vec(&event).unwrap();
    let restored: ProxyEvent = serde_json::from_slice(&serialized).unwrap();
    let ProxyEvent::RequestComplete {
        body_file,
        response,
        ..
    } = &restored
    else {
        unreachable!();
    };
    assert!(body_file.is_none());
    assert!(response.body_metadata().truncated);
    let mut recorder = proxyapi::SessionRecorder::new(0);
    recorder.record(&restored);
    let session = directory.path().join("session.json");
    proxyapi::session::save_session(&session, recorder.session()).unwrap();
    let loaded = proxyapi::session::load_session(&session).unwrap();
    assert!(loaded.flows[0].response.body().is_empty());
    assert!(loaded.flows[0].response.body_metadata().truncated);
    assert_eq!(loaded.flows[0].response.body_metadata().total_seen, 16);
    let har = directory.path().join("capture.har");
    proxyapi::session::export_har(&har, &loaded, None).unwrap();
    let har: serde_json::Value = serde_json::from_slice(&std::fs::read(har).unwrap()).unwrap();
    let content = &har["log"]["entries"][0]["response"]["content"];
    assert_eq!(content["size"], 16);
    assert_eq!(content["text"], "");
    assert!(content["comment"].as_str().unwrap().contains("truncated"));
    for h2 in [false, true] {
        for (method, path, status) in [
            ("HEAD", "/disk", http::StatusCode::OK),
            ("GET", "/no-content", http::StatusCode::NO_CONTENT),
        ] {
            let url = format!("http://{upstream_addr}{path}");
            if h2 {
                let mut client = connect_h2(addr).await;
                let response = client
                    .send_request(
                        Request::builder()
                            .method(method)
                            .uri(&url)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), status);
                assert!(response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty());
            } else {
                let response = send_raw_request(
                    addr,
                    format!(
                    "{method} {url} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                ),
                )
                .await;
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {}", status.as_u16())),
                    "{response}"
                );
                assert!(response.split_once("\r\n\r\n").unwrap().1.is_empty());
            }
            let ProxyEvent::RequestComplete {
                request,
                response,
                body_file,
                cancelled,
                ..
            } = recv_request_complete(&mut event_rx).await
            else {
                unreachable!()
            };
            assert_eq!(request.method().as_str(), method);
            assert_eq!(response.status(), status);
            assert!(!cancelled, "{method} {status} HTTP/2={h2}");
            assert!(
                !response.body_metadata().truncated,
                "{method} {status} HTTP/2={h2}"
            );
            assert_eq!(response.body_metadata().total_seen, 0);
            assert!(response.body().is_empty());
            assert_eq!(
                body_file
                    .expect("complete bodyless capture")
                    .metadata()
                    .unwrap()
                    .len(),
                0
            );
        }
    }
    shutdown_tx.send(()).unwrap();
    upstream_shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn h2_reset_before_origin_headers_completes_intercepted_request() {
    use proxyapi::{InterceptConfig, InterceptDecision};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = isolated_loopback_addr();
    let ca_dir = tempfile::tempdir().unwrap();
    let (event_tx, mut event_rx) = mpsc::channel(10);
    let intercept = InterceptConfig::new();
    intercept.set_enabled(true);
    let config = ProxyConfig {
        addr: proxy_addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept.clone()),
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(Proxy::new(config).start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(proxy_addr).await.unwrap();
    let mut client = connect_h2(proxy_addr).await;
    let response = client.send_request(
        Request::builder()
            .uri(format!("http://{}/pending", origin.local_addr().unwrap()))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    let event = tokio::time::timeout(EVENT_TIMEOUT, event_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ProxyEvent::RequestIntercepted { id, .. } = event else {
        panic!("{event:?}");
    };
    assert!(intercept.resolve(id, InterceptDecision::Forward));
    let (mut upstream, _) = tokio::time::timeout(EVENT_TIMEOUT, origin.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(read_headers(&mut upstream)
        .await
        .starts_with("GET /pending HTTP/1.1"));
    // The origin socket is still open and has sent no response. Dropping this
    // real HTTP/2 response future resets only its stream, before body capture
    // exists; event consumers must still be able to release their pending ID.
    drop(response);
    let event = tokio::time::timeout(EVENT_TIMEOUT, event_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let saved = serde_json::to_value(&event).unwrap();
    assert_eq!(saved["RequestComplete"]["cancelled"], true);
    let event: ProxyEvent = serde_json::from_value(saved).unwrap();
    let ProxyEvent::RequestComplete {
        id: completed,
        response,
        cancelled,
        ..
    } = event
    else {
        panic!("{event:?}");
    };
    assert_eq!(completed, id);
    assert!(cancelled);
    assert!(response.body_metadata().truncated);
    assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.headers().get("x-proxelar-proxy-error"),
        Some(b"exchange ended before response headers".as_slice()),
    );
    drop(upstream);
    shutdown_tx.send(()).unwrap();
    proxy.await.unwrap().unwrap();
}

#[tokio::test]
async fn truncated_upload_is_rejected_before_interception_or_origin_connect() {
    use proxyapi::InterceptConfig;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = isolated_loopback_addr();
    let ca_dir = tempfile::tempdir().unwrap();
    let (event_tx, mut event_rx) = mpsc::channel(10);
    let intercept = InterceptConfig::new();
    intercept.set_enabled(true);
    let config = ProxyConfig {
        addr: proxy_addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: Some(intercept),
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = tokio::spawn(Proxy::new(config).start(async {
        shutdown_rx.await.ok();
    }));
    wait_for_tcp(proxy_addr).await.unwrap();
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let authority = origin.local_addr().unwrap();
    client.write_all(format!("POST http://{authority}/upload HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nprefix").as_bytes()).await.unwrap();
    // Half-close only the upload: the client remains able to receive the error.
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::select! {
        connected = origin.accept() => panic!("incomplete upload reached origin: {connected:?}"),
        read = tokio::time::timeout(EVENT_TIMEOUT, client.read_to_end(&mut response)) => { read.unwrap().unwrap(); }
    }
    assert!(response.starts_with(b"HTTP/1.1 400"), "{response:?}");
    assert!(response.ends_with(b"Incomplete request body"));
    let event = tokio::time::timeout(EVENT_TIMEOUT, event_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ProxyEvent::RequestComplete {
        request, response, ..
    } = event
    else {
        panic!("a broken body must not enter interception: {event:?}");
    };
    assert_eq!(request.body().as_ref(), b"prefix");
    assert!(request.body_metadata().truncated);
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    shutdown_tx.send(()).unwrap();
    proxy.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_forward_proxy_starts_and_shuts_down() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let addr = isolated_loopback_addr();
    let ca_dir = tempfile::tempdir().unwrap();

    let (event_tx, _event_rx) = mpsc::channel::<ProxyEvent>(100);
    let config = ProxyConfig {
        addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };

    let proxy = Proxy::new(config);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

    let handle = tokio::spawn(async move {
        proxy
            .start(async {
                shutdown_rx.await.ok();
            })
            .await
    });

    wait_for_tcp(addr).await.unwrap();

    let _ = shutdown_tx.send(());

    let result = handle.await.unwrap();
    assert!(result.is_ok());
}

#[tokio::test]
async fn forward_proxy_forwards_absolute_http_and_emits_request_complete() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let raw_response = send_raw_request(
        proxy_addr,
        format!(
            "GET http://{upstream_addr}/absolute?via=proxy HTTP/1.1\r\n\
             Host: wrong-host.example\r\n\
             x-client-test: absolute-roundtrip\r\n\
             Connection: close\r\n\
             \r\n"
        ),
    )
    .await;

    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK"),
        "unexpected response:\n{raw_response}"
    );
    assert_response_header(
        &raw_response,
        "x-upstream-path-query",
        "/absolute?via=proxy",
    );
    assert_response_header(&raw_response, "x-upstream-host", &upstream_addr.to_string());
    assert!(raw_response.ends_with("forward response"));

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(request.uri().scheme_str(), Some("http"));
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                upstream_addr.to_string()
            );
            assert_eq!(request.uri().path(), "/absolute");
            assert_eq!(request.uri().query(), Some("via=proxy"));
            assert_eq!(
                request.headers().get("x-client-test"),
                Some(b"absolute-roundtrip".as_slice())
            );
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.body().as_ref(), b"forward response");
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_capture_preserves_interleaved_duplicate_header_order() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let raw_response = send_raw_request(
        proxy_addr,
        format!(
            "GET http://{upstream_addr}/ordered HTTP/1.1\r\n\
             Host: {upstream_addr}\r\n\
             X-Order: first\r\n\
             X-Middle: second\r\n\
             X-Order: third\r\n\
             Connection: close\r\n\
             \r\n"
        ),
    )
    .await;

    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK"),
        "unexpected response:\n{raw_response}"
    );
    let ProxyEvent::RequestComplete { request, .. } = recv_request_complete(&mut event_rx).await
    else {
        panic!("expected RequestComplete event");
    };
    let observed = request
        .headers()
        .iter()
        .filter(|field| field.name_eq("x-order") || field.name_eq("x-middle"))
        .map(|field| (field.name().to_vec(), field.value().to_vec()))
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        vec![
            (b"X-Order".to_vec(), b"first".to_vec()),
            (b"X-Middle".to_vec(), b"second".to_vec()),
            (b"X-Order".to_vec(), b"third".to_vec()),
        ]
    );

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_forwards_h2c_absolute_http_and_emits_http2_capture() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut sender = connect_h2(proxy_addr).await;
    let request = Request::builder()
        .method(http::Method::GET)
        .version(http::Version::HTTP_2)
        .uri(format!("http://{upstream_addr}/h2c?via=proxy"))
        .header("x-client-test", "h2c-absolute-roundtrip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();

    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers()["x-upstream-path-query"],
        "/h2c?via=proxy"
    );
    assert_eq!(
        response.headers()["x-upstream-host"],
        upstream_addr.to_string()
    );
    assert_eq!(response.headers()["x-upstream-version"], "HTTP/1.1");
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"forward response"
    );

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.version(), http::Version::HTTP_2);
            assert_eq!(request.uri().scheme_str(), Some("http"));
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                upstream_addr.to_string()
            );
            assert_eq!(request.uri().path(), "/h2c");
            assert_eq!(
                request.headers().get("x-client-test"),
                Some(b"h2c-absolute-roundtrip".as_slice())
            );
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.body().as_ref(), b"forward response");
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_connect_plain_http_reconstructs_uri_and_emits_request_complete() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(
            format!(
                "CONNECT {upstream_addr} HTTP/1.1\r\n\
                 Host: {upstream_addr}\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let connect_response = read_headers(&mut stream).await;
    assert!(connect_response.starts_with("HTTP/1.1 200 OK"));

    stream
        .write_all(
            format!(
                "GET /tunneled?via=connect HTTP/1.1\r\n\
                 Host: {upstream_addr}\r\n\
                 x-client-test: connect-roundtrip\r\n\
                 Connection: close\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let raw_response = read_to_string_until_eof(&mut stream).await;
    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK"),
        "unexpected tunneled response:\n{raw_response}"
    );
    assert_response_header(
        &raw_response,
        "x-upstream-path-query",
        "/tunneled?via=connect",
    );
    assert_response_header(&raw_response, "x-upstream-host", &upstream_addr.to_string());
    assert!(raw_response.ends_with("forward response"));

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(request.uri().scheme_str(), Some("http"));
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                upstream_addr.to_string()
            );
            assert_eq!(request.uri().path(), "/tunneled");
            assert_eq!(request.uri().query(), Some("via=connect"));
            assert_eq!(
                request.headers().get("x-client-test"),
                Some(b"connect-roundtrip".as_slice())
            );
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.body().as_ref(), b"forward response");
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_h2_connect_tunnels_h2c_requests() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut outer_sender = connect_h2(proxy_addr).await;
    let connect = Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(upstream_addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let connect_response = outer_sender.send_request(connect).await.unwrap();
    assert_eq!(connect_response.status(), http::StatusCode::OK);

    let upgraded = hyper::upgrade::on(connect_response).await.unwrap();
    let mut inner_sender = connect_h2_io(upgraded).await;
    let request = Request::builder()
        .method(http::Method::POST)
        .version(http::Version::HTTP_2)
        .uri(format!("http://{upstream_addr}/h2-tunnel?via=connect"))
        .header("x-client-test", "h2-connect-roundtrip")
        .body(Full::new(Bytes::from_static(b"body through h2 connect")))
        .unwrap();
    let response = inner_sender.send_request(request).await.unwrap();

    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers()["x-upstream-path-query"],
        "/h2-tunnel?via=connect"
    );
    assert_eq!(response.headers()["x-upstream-version"], "HTTP/1.1");
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"forward response"
    );

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.version(), http::Version::HTTP_2);
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/h2-tunnel");
            assert_eq!(request.uri().query(), Some("via=connect"));
            assert_eq!(
                request.headers().get("x-client-test"),
                Some(b"h2-connect-roundtrip".as_slice())
            );
            assert_eq!(request.body().as_ref(), b"body through h2 connect");
            assert_eq!(response.status(), http::StatusCode::OK);
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_serves_certificate_page_for_direct_and_proxelar_requests() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (proxy_addr, shutdown_tx, handle, _event_rx, _ca_dir) = start_forward_proxy().await;

    let direct = send_raw_request(
        proxy_addr,
        format!(
            "GET / HTTP/1.1\r\n\
             Host: {proxy_addr}\r\n\
             Connection: close\r\n\
             \r\n"
        ),
    )
    .await;
    assert!(direct.starts_with("HTTP/1.1 200 OK"));
    assert_response_header(&direct, "content-type", "text/html; charset=utf-8");
    assert!(direct.contains("Certificate Installation"));

    let proxelar = send_raw_request(
        proxy_addr,
        "GET http://proxel.ar/ HTTP/1.1\r\n\
         Host: proxel.ar\r\n\
         Connection: close\r\n\
         \r\n"
            .to_owned(),
    )
    .await;
    assert!(proxelar.starts_with("HTTP/1.1 200 OK"));
    assert!(proxelar.contains(&format!("http://{proxy_addr}/cert/pem")));

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_returns_502_when_upstream_connection_fails() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let unused_upstream = isolated_loopback_addr();
    // Compare the OS's actual diagnostic: Windows and Unix describe the same
    // refused connection differently, and the proxy must preserve either one.
    let expected_error = TcpStream::connect(unused_upstream)
        .await
        .unwrap_err()
        .to_string();
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let raw_response = send_raw_request(
        proxy_addr,
        format!(
            "GET http://{unused_upstream}/missing HTTP/1.1\r\n\
             Host: {unused_upstream}\r\n\
             Connection: close\r\n\
             \r\n"
        ),
    )
    .await;

    assert!(raw_response.starts_with("HTTP/1.1 502 Bad Gateway"));
    assert!(raw_response.ends_with("Bad Gateway"));
    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request,
            response,
            cancelled,
            ..
        } => {
            assert_eq!(request.uri().path(), "/missing");
            assert!(!cancelled);
            assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
            assert_eq!(response.body().as_ref(), b"Bad Gateway");
            let diagnostic =
                std::str::from_utf8(response.headers().get("x-proxelar-proxy-error").unwrap())
                    .unwrap();
            assert_eq!(diagnostic, expected_error);
            assert_response_header(&raw_response, "x-proxelar-proxy-error", diagnostic);
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_connect_plain_http_requires_host_header() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (proxy_addr, shutdown_tx, handle, _event_rx, _ca_dir) = start_forward_proxy().await;
    let unused_upstream = isolated_loopback_addr();

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(
            format!(
                "CONNECT {unused_upstream} HTTP/1.1\r\n\
                 Host: {unused_upstream}\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let connect_response = read_headers(&mut stream).await;
    assert!(connect_response.starts_with("HTTP/1.1 200 OK"));

    stream
        .write_all(
            b"GET /no-host HTTP/1.1\r\n\
              Connection: close\r\n\
              \r\n",
        )
        .await
        .unwrap();

    let raw_response = read_to_string_until_eof(&mut stream).await;
    assert!(raw_response.starts_with("HTTP/1.1 400 Bad Request"));
    assert!(raw_response.ends_with("Bad Request: missing Host header"));

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_connect_unknown_protocol_tunnels_raw_bytes() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (echo_addr, echo_shutdown) = start_raw_echo_server().await;
    let (proxy_addr, shutdown_tx, handle, _event_rx, _ca_dir) = start_forward_proxy().await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(
            format!(
                "CONNECT {echo_addr} HTTP/1.1\r\n\
                 Host: {echo_addr}\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let connect_response = read_headers(&mut stream).await;
    assert!(connect_response.starts_with("HTTP/1.1 200 OK"));

    stream.write_all(b"PING").await.unwrap();
    let mut pong = [0; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut pong),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&pong, b"PONG");

    let _ = shutdown_tx.send(());
    let _ = echo_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_connect_plain_http_serves_cert_page_inside_tunnel() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let unused_upstream = isolated_loopback_addr();
    let (proxy_addr, shutdown_tx, handle, _event_rx, _ca_dir) = start_forward_proxy().await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    write_connect(&mut stream, unused_upstream).await;
    assert!(read_headers(&mut stream)
        .await
        .starts_with("HTTP/1.1 200 OK"));

    stream
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: proxel.ar\r\n\
              Connection: close\r\n\
              \r\n",
        )
        .await
        .unwrap();

    let raw_response = read_to_string_until_eof(&mut stream).await;
    assert!(raw_response.starts_with("HTTP/1.1 200 OK"));
    assert!(raw_response.contains("Certificate Installation"));
    assert!(raw_response.contains(&format!("http://{proxy_addr}/cert/pem")));

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_connect_plain_http_returns_502_when_upstream_fails() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let unused_upstream = isolated_loopback_addr();
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    write_connect(&mut stream, unused_upstream).await;
    assert!(read_headers(&mut stream)
        .await
        .starts_with("HTTP/1.1 200 OK"));

    stream
        .write_all(
            format!(
                "GET /fail HTTP/1.1\r\n\
                 Host: {unused_upstream}\r\n\
                 Connection: close\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let raw_response = read_to_string_until_eof(&mut stream).await;
    assert!(raw_response.starts_with("HTTP/1.1 502 Bad Gateway"));
    assert!(raw_response.ends_with("Bad Gateway"));
    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.uri().path(), "/fail");
            assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
            assert_eq!(response.body().as_ref(), b"Bad Gateway");
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_replays_captured_request_through_proxy_loop() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;
    let (_proxy_addr, shutdown_tx, handle, mut event_rx, replay_tx, _ca_dir) =
        start_forward_proxy_with_replay().await;

    let mut headers = http::HeaderMap::new();
    headers.insert("x-replay", "yes".parse().unwrap());
    let req = ProxiedRequest::new(
        http::Method::GET,
        format!("http://{upstream_addr}/replayed?from=ui")
            .parse()
            .unwrap(),
        http::Version::HTTP_11,
        proxyapi::header::from_http(&headers),
        Bytes::new(),
        10,
    )
    .with_replay_of(Some(7));
    replay_tx.send(req).await.unwrap();

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            // The new flow names the flow it was replayed from.
            assert_eq!(request.replay_of(), Some(7));
            assert_eq!(request.uri().path(), "/replayed");
            assert_eq!(request.uri().query(), Some("from=ui"));
            assert_eq!(request.headers().get("x-replay"), Some(b"yes".as_slice()));
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(response.body().as_ref(), b"forward response");
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_replay_failure_emits_request_complete() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let unused_upstream = isolated_loopback_addr();
    let (_proxy_addr, shutdown_tx, handle, mut event_rx, replay_tx, _ca_dir) =
        start_forward_proxy_with_replay().await;

    let req = ProxiedRequest::new(
        http::Method::GET,
        format!("http://{unused_upstream}/missing").parse().unwrap(),
        http::Version::HTTP_11,
        proxyapi_models::HeaderBlock::new(),
        Bytes::new(),
        10,
    );
    replay_tx.send(req).await.unwrap();

    match recv_request_complete(&mut event_rx).await {
        ProxyEvent::RequestComplete {
            request, response, ..
        } => {
            assert_eq!(request.uri().path(), "/missing");
            assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
            assert!(String::from_utf8_lossy(response.body()).contains("Replay request failed"));
        }
        other => panic!("expected RequestComplete event, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_websocket_upgrade_emits_connection_frames_and_close() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_websocket_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://{upstream_addr}/ws HTTP/1.1\r\n\
                 Host: {upstream_addr}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let handshake = read_headers(&mut stream).await;
    assert!(handshake.starts_with("HTTP/1.1 101 Switching Protocols"));

    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
    ws.send(Message::Text("hello".into())).await.unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply, Message::Text("echo:hello".into()));
    ws.close(None).await.unwrap();

    let mut saw_connected = false;
    let mut saw_client_frame = false;
    let mut saw_server_frame = false;
    let mut saw_closed = false;

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !(saw_connected && saw_client_frame && saw_server_frame && saw_closed) {
            match event_rx.recv().await.unwrap() {
                ProxyEvent::WebSocketConnected {
                    request, response, ..
                } => {
                    saw_connected = true;
                    assert_eq!(request.uri().path(), "/ws");
                    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
                }
                ProxyEvent::WebSocketFrame { frame, .. } => match frame.direction {
                    proxyapi_models::WsDirection::ClientToServer => {
                        if frame.payload.as_ref() == b"hello" {
                            saw_client_frame = true;
                        }
                    }
                    proxyapi_models::WsDirection::ServerToClient => {
                        if frame.payload.as_ref() == b"echo:hello" {
                            saw_server_frame = true;
                        }
                    }
                },
                ProxyEvent::WebSocketClosed { .. } => saw_closed = true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn forward_proxy_h2_extended_connect_websocket_emits_matching_events() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_websocket_upstream_server().await;
    let (proxy_addr, shutdown_tx, handle, mut event_rx, _ca_dir) = start_forward_proxy().await;

    let mut sender = connect_h2(proxy_addr).await;
    // The protocol-core test asserts the setting explicitly. Let Hyper's
    // background connection task consume it before constructing :protocol.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut invalid = Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(format!("http://{upstream_addr}/invalid-ws-h2"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    invalid
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let invalid = sender.send_request(invalid).await.unwrap();
    assert_eq!(invalid.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"Invalid RFC 8441 WebSocket request"
    );

    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(format!("http://{upstream_addr}/ws-h2"))
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    request
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.version(), http::Version::HTTP_2);

    let upgraded = hyper::upgrade::on(response).await.unwrap();
    let mut websocket =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, None).await;
    websocket
        .send(Message::Text("hello-h2".into()))
        .await
        .unwrap();
    assert_eq!(
        websocket.next().await.unwrap().unwrap(),
        Message::Text("echo:hello-h2".into())
    );
    let _ = websocket.close(None).await;

    let mut saw_connected = false;
    let mut saw_client_frame = false;
    let mut saw_server_frame = false;
    let mut saw_closed = false;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !(saw_connected && saw_client_frame && saw_server_frame && saw_closed) {
            match event_rx.recv().await.unwrap() {
                ProxyEvent::WebSocketConnected {
                    request, response, ..
                } => {
                    saw_connected = true;
                    assert_eq!(request.version(), http::Version::HTTP_2);
                    assert_eq!(request.method(), http::Method::CONNECT);
                    assert_eq!(request.uri().path(), "/ws-h2");
                    assert_eq!(response.status(), http::StatusCode::OK);
                }
                ProxyEvent::WebSocketFrame { frame, .. } => match frame.direction {
                    proxyapi_models::WsDirection::ClientToServer => {
                        saw_client_frame |= frame.payload.as_ref() == b"hello-h2";
                    }
                    proxyapi_models::WsDirection::ServerToClient => {
                        saw_server_frame |= frame.payload.as_ref() == b"echo:hello-h2";
                    }
                },
                ProxyEvent::WebSocketClosed { .. } => saw_closed = true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

fn bound_listener_config(
    mode: ProxyMode,
    ca_dir: &tempfile::TempDir,
) -> (ProxyConfig, mpsc::Receiver<ProxyEvent>) {
    let (event_tx, event_rx) = mpsc::channel::<ProxyEvent>(100);
    let config = ProxyConfig {
        // Ignored: the proxy serves the listener it is given.
        addr: "192.0.2.1:9".parse().unwrap(),
        mode,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };
    (config, event_rx)
}

#[tokio::test]
async fn serve_captures_traffic_on_a_pre_bound_tcp_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    // The caller owns the address, so a second bind fails before any proxy runs.
    assert_eq!(
        std::net::TcpListener::bind(proxy_addr).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    // Connected before the proxy runs: the connection waits in the backlog.
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();

    let ca_dir = tempfile::tempdir().unwrap();
    let (config, mut event_rx) = bound_listener_config(ProxyMode::Forward, &ca_dir);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        Proxy::new(config)
            .serve(listener, async {
                shutdown_rx.await.ok();
            })
            .await
    });

    stream
        .write_all(
            format!(
                "GET http://{upstream_addr}/pre-bound HTTP/1.1\r\n\
                 Host: {upstream_addr}\r\n\
                 Connection: close\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let raw_response = read_to_string_until_eof(&mut stream).await;
    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK"),
        "unexpected response:\n{raw_response}"
    );
    let ProxyEvent::RequestComplete { request, .. } = recv_request_complete(&mut event_rx).await
    else {
        panic!("expected RequestComplete event");
    };
    assert_eq!(request.uri().path(), "/pre-bound");

    // The certificate page is recognized by the listener's own address, not
    // by the ignored `ProxyConfig::addr`.
    let cert_page = send_raw_request(
        proxy_addr,
        format!("GET / HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        cert_page.starts_with("HTTP/1.1 200 OK"),
        "unexpected response:\n{cert_page}"
    );

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn serve_captures_traffic_on_a_unix_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (upstream_addr, upstream_shutdown) = start_upstream_server().await;

    let socket_dir = tempfile::tempdir().unwrap();
    let socket_path = socket_dir.path().join("proxy.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let ca_dir = tempfile::tempdir().unwrap();
    let (config, mut event_rx) = bound_listener_config(ProxyMode::Forward, &ca_dir);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        Proxy::new(config)
            .serve(listener, async {
                shutdown_rx.await.ok();
            })
            .await
    });

    let mut stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
    stream
        .write_all(
            format!(
                "GET http://{upstream_addr}/unix HTTP/1.1\r\n\
                 Host: {upstream_addr}\r\n\
                 Connection: close\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut raw_response = String::new();
    tokio::time::timeout(EVENT_TIMEOUT, stream.read_to_string(&mut raw_response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK"),
        "unexpected response:\n{raw_response}"
    );
    let ProxyEvent::RequestComplete { request, .. } = recv_request_complete(&mut event_rx).await
    else {
        panic!("expected RequestComplete event");
    };
    assert_eq!(request.uri().path(), "/unix");

    let _ = shutdown_tx.send(());
    let _ = upstream_shutdown.send(());
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn serve_rejects_modes_that_cannot_use_the_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca_dir = tempfile::tempdir().unwrap();
    let udp = ProxyMode::Udp {
        target: "127.0.0.1:9".parse().unwrap(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = Proxy::new(bound_listener_config(udp, &ca_dir).0)
        .serve(listener, async {})
        .await
        .expect_err("UDP mode has no TCP clients");
    assert!(error.to_string().contains("Proxy::start"), "{error}");

    #[cfg(unix)]
    for mode in [
        ProxyMode::Socks5,
        ProxyMode::Reverse {
            target: "http://127.0.0.1:9".parse().unwrap(),
        },
    ] {
        let socket_dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::UnixListener::bind(socket_dir.path().join("p.sock")).unwrap();
        let error = Proxy::new(bound_listener_config(mode, &ca_dir).0)
            .serve(listener, async {})
            .await
            .expect_err("only forward mode serves Unix listeners");
        assert!(error.to_string().contains("TCP listeners"), "{error}");
    }
}

async fn start_forward_proxy() -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), proxyapi::Error>>,
    mpsc::Receiver<ProxyEvent>,
    tempfile::TempDir,
) {
    let proxy_addr = isolated_loopback_addr();
    let ca_dir = tempfile::tempdir().unwrap();
    let (event_tx, event_rx) = mpsc::channel::<ProxyEvent>(100);
    let config = ProxyConfig {
        addr: proxy_addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    };

    let proxy = Proxy::new(config);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        proxy
            .start(async {
                shutdown_rx.await.ok();
            })
            .await
    });

    wait_for_tcp(proxy_addr).await.unwrap();

    (proxy_addr, shutdown_tx, handle, event_rx, ca_dir)
}

async fn start_forward_proxy_with_replay() -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), proxyapi::Error>>,
    mpsc::Receiver<ProxyEvent>,
    mpsc::Sender<ProxiedRequest>,
    tempfile::TempDir,
) {
    let proxy_addr = isolated_loopback_addr();
    let ca_dir = tempfile::tempdir().unwrap();
    let (event_tx, event_rx) = mpsc::channel::<ProxyEvent>(100);
    let (replay_tx, replay_rx) = mpsc::channel::<ProxiedRequest>(4);
    let config = ProxyConfig {
        addr: proxy_addr,
        mode: ProxyMode::Forward,
        event_tx,
        ca_dir: ca_dir.path().to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: DEFAULT_BODY_CAPTURE_LIMIT,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: Some(replay_rx),
    };

    let proxy = Proxy::new(config);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        proxy
            .start(async {
                shutdown_rx.await.ok();
            })
            .await
    });

    wait_for_tcp(proxy_addr).await.unwrap();

    (proxy_addr, shutdown_tx, handle, event_rx, replay_tx, ca_dir)
}

async fn wait_for_tcp(addr: SocketAddr) -> Result<(), std::io::Error> {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    loop {
        match TcpStream::connect(addr).await {
            Ok(_) => return Ok(()),
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn connect_h2(addr: SocketAddr) -> hyper::client::conn::http2::SendRequest<Full<Bytes>> {
    let stream = TcpStream::connect(addr).await.unwrap();
    connect_h2_io(TokioIo::new(stream)).await
}

async fn connect_h2_io<I>(io: I) -> hyper::client::conn::http2::SendRequest<Full<Bytes>>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
}

async fn write_connect(stream: &mut TcpStream, authority: SocketAddr) {
    stream
        .write_all(
            format!(
                "CONNECT {authority} HTTP/1.1\r\n\
                 Host: {authority}\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}

async fn start_upstream_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((stream, _)) = result else {
                        break;
                    };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(upstream_response);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    });
                }
                _ = &mut shutdown_rx => break,
            }
        }
    });

    (addr, shutdown_tx)
}

async fn start_raw_echo_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        tokio::select! {
            result = listener.accept() => {
                let Ok((mut stream, _)) = result else {
                    return;
                };
                let mut ping = [0; 4];
                if stream.read_exact(&mut ping).await.is_ok() && &ping == b"PING" {
                    let _ = stream.write_all(b"PONG").await;
                }
            }
            _ = &mut shutdown_rx => {}
        }
    });

    (addr, shutdown_tx)
}

async fn start_websocket_upstream_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                result = listener.accept() => {
                    let Ok((stream, _)) = result else {
                        break;
                    };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(websocket_upstream_response);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .with_upgrades()
                            .await;
                    });
                }
                _ = &mut shutdown_rx => break,
            }
        }
    });

    (addr, shutdown_tx)
}

async fn websocket_upstream_response(
    mut req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(&mut req).await else {
            return;
        };
        let mut ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        if let Some(Ok(Message::Text(text))) = ws.next().await {
            let _ = ws.send(Message::Text(format!("echo:{text}").into())).await;
        }
        let _ = ws.close(None).await;
    });

    Ok(Response::builder()
        .status(http::StatusCode::SWITCHING_PROTOCOLS)
        .header(hyper::header::CONNECTION, "Upgrade")
        .header(hyper::header::UPGRADE, "websocket")
        .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        .body(Full::new(Bytes::new()))
        .unwrap())
}

async fn upstream_response(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.uri().path() == "/no-content" {
        return Ok(Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let path_query = req
        .uri()
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .unwrap_or("/");
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");

    Ok(Response::builder()
        .status(http::StatusCode::OK)
        .header("x-upstream-path-query", path_query)
        .header("x-upstream-host", host)
        .header("x-upstream-version", format!("{:?}", req.version()))
        .body(Full::new(Bytes::from_static(b"forward response")))
        .unwrap())
}

async fn send_raw_request(addr: SocketAddr, request: String) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    read_to_string_until_eof(&mut stream).await
}

async fn read_headers(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1];

    loop {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        bytes.push(buf[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    String::from_utf8(bytes).unwrap()
}

async fn read_to_string_until_eof(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8(bytes).unwrap()
}

fn assert_response_header(response: &str, name: &str, value: &str) {
    let headers = response
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let needle = format!(
        "{}: {}",
        name.to_ascii_lowercase(),
        value.to_ascii_lowercase()
    );
    assert!(
        headers.contains(&needle),
        "missing response header `{needle}` in:\n{response}"
    );
}

async fn recv_request_complete(event_rx: &mut mpsc::Receiver<ProxyEvent>) -> ProxyEvent {
    tokio::time::timeout(EVENT_TIMEOUT, async {
        loop {
            let event = event_rx.recv().await.unwrap();
            if matches!(event, ProxyEvent::RequestComplete { .. }) {
                return event;
            }
        }
    })
    .await
    .unwrap()
}
