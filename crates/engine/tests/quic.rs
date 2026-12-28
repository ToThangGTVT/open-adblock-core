//! A real QUIC client (quinn) through the tunnel engine. A local UDP socket stands in for the
//! app's side of the TUN device: datagrams are wrapped in IP packets and back.
use openadblock_engine::{
    dns, filter, policy,
    sockets::Protector,
    tun::{Engine, NetworkConfig},
};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    os::{fd::OwnedFd, unix::net::UnixDatagram},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const APP: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 1)),
    40443,
);

#[derive(Default)]
struct Guard {
    sockets: AtomicU64,
    deny: bool,
}
impl Protector for Guard {
    fn protect(&self, _: i32) -> io::Result<()> {
        self.sockets.fetch_add(1, Ordering::Relaxed);
        if self.deny {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn owner(&self, _: u8, _: SocketAddr, _: SocketAddr) -> Option<u32> {
        Some(12345)
    }
}
#[derive(Default)]
struct Events(Mutex<String>);
impl dns::EventSink for Events {
    fn batch(&self, json: &str) {
        self.0.lock().unwrap().push_str(json);
    }
}

/// Connects to `name` at `remote` through a fresh engine. Returns the handshake result, or
/// `None` if there was no answer within `wait`.
fn connect(
    name: &str,
    remote: SocketAddr,
    guard: Arc<Guard>,
    wait: Duration,
) -> Option<Result<(), quinn::ConnectionError>> {
    let (fd, tun) = UnixDatagram::pair().unwrap();
    // macOS gives these sockets 4 KiB, less than one flight of handshake datagrams.
    for socket in [socket2::SockRef::from(&fd), socket2::SockRef::from(&tun)] {
        socket.set_recv_buffer_size(256 * 1024).unwrap();
        socket.set_send_buffer_size(256 * 1024).unwrap();
    }
    let mut engine = Engine::start(OwnedFd::from(fd), guard, NetworkConfig::default()).unwrap();
    let shim = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = shim.local_addr().unwrap();
    let client = Arc::new(Mutex::new(None));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    shim.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    tun.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let up = {
        let (shim, tun) = (shim.try_clone().unwrap(), tun.try_clone().unwrap());
        let (client, stop) = (client.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buffer = [0; 65535];
            while !stop.load(Ordering::Relaxed) {
                let Ok((length, from)) = shim.recv_from(&mut buffer) else {
                    continue;
                };
                *client.lock().unwrap() = Some(from);
                let (SocketAddr::V4(app), SocketAddr::V4(to)) = (APP, remote) else {
                    unreachable!()
                };
                let mut packet = vec![];
                etherparse::PacketBuilder::ipv4(app.ip().octets(), to.ip().octets(), 64)
                    .udp(app.port(), to.port())
                    .write(&mut packet, &buffer[..length])
                    .unwrap();
                tun.send(&packet).unwrap();
            }
        })
    };
    let down = {
        let (client, stop) = (client.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buffer = [0; 65535];
            while !stop.load(Ordering::Relaxed) {
                let Ok(length) = tun.recv(&mut buffer) else {
                    continue;
                };
                let packet = etherparse::SlicedPacket::from_ip(&buffer[..length]).unwrap();
                if let Some(etherparse::TransportSlice::Udp(udp)) = packet.transport {
                    let to = client.lock().unwrap().unwrap();
                    let _ = shim.send_to(udp.payload(), to);
                }
            }
        })
    };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            // Filler protocols push the ClientHello past one datagram, as Chrome's does.
            tls.alpn_protocols = vec![b"h3".to_vec()];
            tls.alpn_protocols
                .extend((0..8).map(|index| vec![b'a' + index; 200]));
            let config = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
            ));
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let connecting = endpoint.connect_with(config, address, name).unwrap();
            tokio::time::timeout(wait, connecting)
                .await
                .ok()
                .map(|result| result.map(|_| ()))
        });
    stop.store(true, Ordering::Relaxed);
    up.join().unwrap();
    down.join().unwrap();
    engine.shutdown();
    result
}
fn setup(rules: &str) {
    policy::configure(r#"{"packages":{"12345":["com.test"]}}"#);
    assert!(filter::replace("", rules).errors.is_empty());
}

#[test]
fn blocked_server_name_on_hardcoded_ip_opens_no_socket_and_others_pass() {
    let events = Arc::new(Events::default());
    dns::set_sink(Some(events.clone()));
    setup("||hardcoded.test^$app=com.test");
    let remote = SocketAddr::from(([203, 0, 113, 9], 443));
    for (name, sockets) in [("ads.hardcoded.test", 0), ("allowed.test", 1)] {
        let guard = Arc::new(Guard {
            deny: true,
            ..Guard::default()
        });
        // Long enough for quinn to retransmit its first flight.
        assert!(connect(name, remote, guard.clone(), Duration::from_millis(2500)).is_none());
        let opened = guard.sockets.load(Ordering::Relaxed);
        assert_eq!(opened.min(1), sockets, "{name}");
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while !events.0.lock().unwrap().contains("allowed.test") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = events.0.lock().unwrap().clone();
    assert!(log.contains("||hardcoded.test^$app=com.test"), "{log}");
    assert!(log.contains(r#""protocol":"quic""#), "{log}");
    assert_eq!(log.matches(r#""ads.hardcoded.test""#).count(), 1, "{log}");
    assert_eq!(log.matches(r#""allowed.test""#).count(), 1, "{log}");
    dns::set_sink(None);
    filter::replace("", "");
    policy::configure("{}");
}

/// The held first flight reaches a real server intact and the handshake completes.
#[test]
#[ignore = "needs internet access"]
fn live_quic_handshake_completes_through_the_filter() {
    let remote = SocketAddr::from(([1, 1, 1, 1], 443));
    let wait = Duration::from_secs(5);
    let name = "cloudflare-dns.com";
    setup("||other.test^");
    let result = connect(name, remote, Arc::default(), wait);
    assert!(matches!(result, Some(Ok(()))), "{result:?}");
    setup("||cloudflare-dns.com^");
    let guard: Arc<Guard> = Arc::default();
    assert!(connect(name, remote, guard.clone(), wait).is_none());
    assert_eq!(guard.sockets.load(Ordering::Relaxed), 0);
    filter::replace("", "");
    policy::configure("{}");
}
