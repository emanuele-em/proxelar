use http::uri::Authority;
use proxyapi::ca::{CertificateAuthority, Ssl};

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[test]
fn test_ssl_load_or_generate_creates_valid_ca() {
    let dir = tempfile::tempdir().unwrap();
    let _ssl = Ssl::load_or_generate(dir.path()).unwrap();
}

#[test]
fn test_ssl_load_or_generate_reloads_existing() {
    let dir = tempfile::tempdir().unwrap();
    let ssl1 = Ssl::load_or_generate(dir.path()).unwrap();
    let pem1 = ssl1.ca_cert_pem();

    let ssl2 = Ssl::load_or_generate(dir.path()).unwrap();
    let pem2 = ssl2.ca_cert_pem();

    assert_eq!(pem1, pem2, "Reloaded cert should match the original");
}

#[tokio::test]
async fn test_gen_server_config_creates_cert() {
    install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ssl = Ssl::load_or_generate(dir.path()).unwrap();
    let authority: Authority = "example.com:443".parse().unwrap();
    let config = ssl.gen_server_config(&authority).await.unwrap();
    assert_eq!(
        config.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
}

#[tokio::test]
async fn tls_handshake_includes_the_ca_for_public_key_pinning() {
    use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    install_crypto_provider();
    let directory = tempfile::tempdir().unwrap();
    let ssl = Ssl::load_or_generate(directory.path()).unwrap();
    let root = CertificateDer::from_pem_slice(&ssl.ca_cert_pem()).unwrap();
    let authority: Authority = "news.ycombinator.com:443".parse().unwrap();
    let server_config = ssl.gen_server_config(&authority).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
            .accept(socket)
            .await
            .unwrap();
        let mut received = [0];
        tls.read_exact(&mut received).await.unwrap();
        assert_eq!(received, [1]);
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client_config))
        .connect(
            ServerName::try_from("news.ycombinator.com").unwrap(),
            socket,
        )
        .await
        .unwrap();
    let certificates = tls.get_ref().1.peer_certificates().unwrap();
    // A client checking a CA public-key pin can inspect only certificates sent
    // by the server. Trusting the root locally does not put it in this list.
    assert_eq!(certificates.len(), 2);
    assert_eq!(certificates[1], root);
    tls.write_all(&[1]).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_cert_caching() {
    install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ssl = Ssl::load_or_generate(dir.path()).unwrap();
    let authority: Authority = "cached.example.com:443".parse().unwrap();
    let config1 = ssl.gen_server_config(&authority).await.unwrap();
    let config2 = ssl.gen_server_config(&authority).await.unwrap();
    // Both should return the same Arc (cached)
    assert!(std::sync::Arc::ptr_eq(&config1, &config2));
}

#[test]
fn test_ca_cert_pem_returns_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ssl = Ssl::load_or_generate(dir.path()).unwrap();
    let pem = ssl.ca_cert_pem();
    assert!(!pem.is_empty());
    // PEM should start with -----BEGIN
    let pem_str = std::str::from_utf8(&pem).expect("PEM should be valid UTF-8");
    assert!(pem_str.contains("BEGIN CERTIFICATE"));
}
