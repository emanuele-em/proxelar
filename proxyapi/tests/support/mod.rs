//! Helpers shared by the integration tests.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

/// Returns a loopback address whose port no other test in this binary is
/// given, free on both TCP and UDP when this is called.
///
/// Tests that need an address before anything listens on it, such as a proxy
/// that binds it later or an upstream that must refuse connections, cannot use
/// a port found by binding port 0 and closing it: until the address is used,
/// another test binding port 0 in parallel can be given that same port. These
/// ports come from 20000-29999, below the ranges port 0 draws from on Linux
/// (32768 and up), macOS and Windows (49152 and up), and each call gets a
/// different one. Ports already in use or reserved by the system are skipped.
pub fn isolated_loopback_addr() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = std::process::id() % 10_000;
    for _ in 0..10_000 {
        let offset = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20_000 + (start + offset) % 10_000;
        let addr = SocketAddr::from(([127, 0, 0, 1], port as u16));
        // HTTP/3 and DNS proxies bind UDP on the same address.
        if TcpListener::bind(addr).is_ok() && UdpSocket::bind(addr).is_ok() {
            return addr;
        }
    }
    panic!("no loopback port free between 20000 and 29999");
}
