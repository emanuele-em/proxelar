//! Exercise connection reuse and overlapping bodies against a public HTTP origin.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{Method, StatusCode, Version};
use proxelar_proto::http1::{BoxIo, ConnectionConfig, Http1Connector, Http1Pool, PoolKey};
use proxelar_proto::{BoxFuture, ErrorKind, ProtocolError, ProxyBody, ProxyRequest, RequestHead};
use proxyapi_models::HeaderBlock;

struct TcpConnector(Arc<AtomicUsize>);

impl Http1Connector for TcpConnector {
    fn connect(&self, key: PoolKey) -> BoxFuture<'static, Result<BoxIo, ProtocolError>> {
        let connections = Arc::clone(&self.0);
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(key.destination)
                .await
                .map_err(|error| ProtocolError::new(ErrorKind::Io, error.to_string()))?;
            connections.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(stream) as BoxIo)
        })
    }
}

fn request(path: &str) -> ProxyRequest {
    let mut headers = HeaderBlock::new();
    headers.add("Host", "httpbingo.org").unwrap();
    headers.add("User-Agent", "proxelar").unwrap();
    ProxyRequest::new(
        RequestHead::new(
            Method::GET,
            path.parse().unwrap(),
            Version::HTTP_11,
            headers,
        ),
        ProxyBody::empty(),
    )
}

async fn overlapping_responses(cancel_one: bool) {
    let connections = Arc::new(AtomicUsize::new(0));
    let pool = Http1Pool::new(
        TcpConnector(Arc::clone(&connections)),
        ConnectionConfig::default(),
    );
    let key = PoolKey {
        destination: "httpbingo.org:80".into(),
        tls: false,
        outbound_route: None,
    };
    let mut bodies = Vec::new();
    for index in 0..5 {
        let response = pool
            .send(
                key.clone(),
                request(&format!(
                    "/drip?duration=10&numbytes=1000&delay=0&download={index}"
                )),
            )
            .await
            .unwrap();
        assert_eq!(response.head.status, StatusCode::OK);
        bodies.push(response.body);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 5);
    if cancel_one {
        // A caller abandoning a response must not hold up other requests while
        // the driver finishes draining the origin's remaining bytes.
        drop(bodies.remove(0));
    }
    let started = Instant::now();
    let response = pool.send(key.clone(), request("/get")).await.unwrap();
    assert_eq!(response.head.status, StatusCode::OK);
    let body = response.body.collect().await.unwrap().data;
    assert!(std::str::from_utf8(&body)
        .unwrap()
        .contains("http://httpbingo.org/get"));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(connections.load(Ordering::SeqCst), 6);

    // The new connection remains reusable even while all earlier responses
    // are busy. Their removal from the pool must not interrupt their bodies.
    let response = pool.send(key, request("/get")).await.unwrap();
    assert_eq!(response.head.status, StatusCode::OK);
    assert!(!response.body.collect().await.unwrap().data.is_empty());
    assert_eq!(connections.load(Ordering::SeqCst), 6);
    for body in bodies {
        assert_eq!(
            body.collect().await.unwrap().data.as_ref(),
            vec![b'*'; 1000]
        );
    }
}

#[tokio::test]
async fn busy_connections_do_not_block_new_requests_or_lose_response_bodies() {
    overlapping_responses(false).await;
}

#[tokio::test]
async fn cancelled_response_does_not_block_new_requests_while_draining() {
    overlapping_responses(true).await;
}
