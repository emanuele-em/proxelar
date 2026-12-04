mod support;

use proxyapi::{DnsConfig, Proxy, ProxyConfig, ProxyMode, UpstreamTlsConfig};
use support::isolated_loopback_addr;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

fn proxy(addr: std::net::SocketAddr, mode: ProxyMode, ca_dir: &std::path::Path) -> Proxy {
    let (event_tx, _) = mpsc::channel(10);
    Proxy::new(ProxyConfig {
        addr,
        mode,
        event_tx,
        ca_dir: ca_dir.to_path_buf(),
        upstream_tls: UpstreamTlsConfig::Default,
        intercept: None,
        body_capture_limit: None,
        #[cfg(feature = "scripting")]
        script_path: None,
        replay_rx: None,
    })
}

#[tokio::test]
async fn datagram_modes_report_bind_conflicts_and_release_ports_on_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let addr = isolated_loopback_addr();
    let udp = || ProxyMode::Udp {
        target: "127.0.0.1:53".parse().unwrap(),
    };
    let dns = || ProxyMode::Dns {
        config: DnsConfig::new("127.0.0.1:53".parse().unwrap()),
    };

    let reserved = UdpSocket::bind(addr).await.unwrap();
    for mode in [udp(), dns()] {
        let proxy = proxy(addr, mode, directory.path());
        assert!(proxy.start(std::future::ready(())).await.is_err());
    }
    drop(reserved);

    // DNS mode also listens on TCP, so a TCP conflict alone stops it.
    let reserved = TcpListener::bind(addr).await.unwrap();
    let error = proxy(addr, dns(), directory.path())
        .start(std::future::ready(()))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("DNS TCP listener"), "{error}");
    drop(reserved);

    for mode in [udp(), dns()] {
        let proxy = proxy(addr, mode, directory.path());
        proxy.start(std::future::ready(())).await.unwrap();
        drop(UdpSocket::bind(addr).await.unwrap());
        drop(TcpListener::bind(addr).await.unwrap());
    }
    // DNS and raw UDP startup should not generate an unused TLS CA.
    assert!(!directory.path().join("proxelar-ca.pem").exists());
}
