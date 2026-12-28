//! Bounded connected UDP NAT. Each flow expires after 120 seconds without traffic.
mod quic;
use crate::{
    sockets::{self, Protector, Stats},
    tun::NetworkConfig,
};
use futures_util::StreamExt;
use netstack_smoltcp::UdpSocket;
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
};

type Key = (SocketAddr, SocketAddr);
pub async fn serve(
    udp: UdpSocket,
    raw_replies: mpsc::Sender<Vec<u8>>,
    protector: Arc<dyn Protector>,
    stats: Arc<Stats>,
    mut network: watch::Receiver<NetworkConfig>,
    dns: crate::dns::Session,
) {
    let (mut incoming, _unused_writer) = udp.split();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(512);
    let mut entries: HashMap<Key, (u64, mpsc::Sender<Vec<u8>>)> = HashMap::new();
    let mut flows = JoinSet::new();
    let mut serial = 0u64;
    let mut dns_jobs = JoinSet::new();
    let dns_limit = Arc::new(tokio::sync::Semaphore::new(128));
    let mut owners = crate::policy::OwnerCache::default();
    let mut reported = Reported::default();
    let mut quic = quic::Flows::default();
    let mut firewall = crate::policy::firewall_changes();
    loop {
        tokio::select! {
            biased;
            changed = firewall.changed() => {
                if changed.is_err() { break; }
                dns_jobs.abort_all(); while dns_jobs.join_next().await.is_some() {}
                entries.clear();
                quic.clear();
                flows.abort_all(); while flows.join_next().await.is_some() {}
                while reply_rx.try_recv().is_ok() {}
            }
            changed = network.changed() => {
                if changed.is_err() { break; }
                dns_jobs.abort_all(); while dns_jobs.join_next().await.is_some() {}
                dns.reset().await;
                entries.clear();
                quic.clear();
                flows.abort_all();
                while flows.join_next().await.is_some() {}
                while reply_rx.try_recv().is_ok() {}
                if let Some(applied) = &network.borrow().applied { applied.fetch_add(1, std::sync::atomic::Ordering::Release); }
            }
            _ = dns_jobs.join_next(), if !dns_jobs.is_empty() => {}
            ended = flows.join_next(), if !flows.is_empty() => {
                if let Some(Ok((key, generation))) = ended {
                    if entries.get(&key).is_some_and(|(id, _)| *id == generation) { entries.remove(&key); }
                }
            }
            reply = reply_rx.recv() => {
                if let Some((data, source, destination)) = reply {
                    // Upstream WriteHalf drops empty UDP payloads. Keep all datagrams intact.
                    if let Ok(packet) = encode_reply(&data, source, destination) {
                        if raw_replies.send(packet).await.is_err() { break; }
                    }
                }
            }
            packet = incoming.next() => {
                let Some((mut data, client, original)) = packet else { break; };
                let owner = owners.owner(protector.as_ref(), 17, client, original);
                if owner.blocked {
                    if reported.first((client, original)) {
                        crate::dns::event(original.ip().to_string(), true, Some("Tường lửa · Chặn truy cập mạng".into()), false, owner.uid, "firewall");
                    }
                    continue;
                }
                if let Some(domain) = drops_quic(&owner, original) {
                    if reported.first((client, original)) {
                        crate::dns::event(domain.unwrap_or_else(|| original.ip().to_string()), true, Some("QUIC policy · UDP/443".into()), false, owner.uid, "quic");
                    }
                    continue;
                }
                if original.port() == 53 {
                    let Ok(permit) = dns_limit.clone().try_acquire_owned() else { continue; };
                    let session = dns.clone(); let replies = reply_tx.clone(); let physical = network.borrow().dns;
                    dns_jobs.spawn(async move {
                        let _permit = permit;
                        if let Ok(response) = session.resolve_for(&data, physical, false, &owner).await { let _ = replies.send((response, original, client)).await; }
                    });
                    continue;
                }
                let key = (client, original);
                if let Some((_, sender)) = entries.get(&key) {
                    match sender.try_send(data) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(returned)) => { data = returned; entries.remove(&key); }
                    }
                }
                if entries.len() >= 1024 { continue; }
                let Some(destination) = network.borrow().destination(original) else { continue; };
                let datagrams = if original.port() == 443 && !owner.bypass {
                    let Some(opened) = quic.inspect(key, data) else { continue; };
                    if blocks_quic(&opened, &owner, key, &mut reported) { quic.block(key); continue; }
                    opened.datagrams
                } else {
                    vec![data]
                };
                serial = serial.wrapping_add(1);
                let generation = serial;
                let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(32);
                for data in datagrams { let _ = sender.try_send(data); }
                entries.insert(key, (generation, sender));
                let protector = protector.clone();
                let stats = stats.clone();
                let replies = reply_tx.clone();
                flows.spawn(async move {
                    if let Ok(socket) = sockets::connect_udp(destination, protector.as_ref(), &stats).await {
                        loop {
                            let activity = async {
                                tokio::select! {
                                    data = receiver.recv() => match data {
                                        Some(data) => socket.send(&data).await.map(|_| ()),
                                        None => Err(std::io::ErrorKind::BrokenPipe.into()),
                                    },
                                    received = receive(&socket) => {
                                        replies.send((received?, original, client)).await
                                            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
                                    }
                                }
                            };
                            if !matches!(tokio::time::timeout(Duration::from_secs(120), activity).await, Ok(Ok(()))) { break; }
                        }
                    }
                    (key, generation)
                });
            }
        }
    }
    dns_jobs.abort_all();
    while dns_jobs.join_next().await.is_some() {}
    flows.abort_all();
    while flows.join_next().await.is_some() {}
}

/// Receives one datagram in full (up to 64 KiB, so nothing is truncated) without a per-flow
/// buffer: each of up to 1024 flows used to own a 64 KiB `vec!`, 64 MB in all. The datagram is
/// read synchronously into one buffer per thread and copied out at its real size.
async fn receive(socket: &tokio::net::UdpSocket) -> std::io::Result<Vec<u8>> {
    thread_local! {
        static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 65535]);
    }
    loop {
        socket.readable().await?;
        let received = BUFFER.with_borrow_mut(|buffer| {
            socket
                .try_recv(buffer)
                .map(|length| buffer[..length].to_vec())
        });
        match received {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

/// Flows already in the log, so retransmissions do not repeat their event.
#[derive(Default)]
struct Reported(HashMap<Key, std::time::Instant>);
impl Reported {
    const WINDOW: Duration = Duration::from_secs(30);
    /// Whether the flow has not been reported within the window; records it if so.
    fn first(&mut self, key: Key) -> bool {
        if self
            .0
            .get(&key)
            .is_some_and(|at| at.elapsed() < Self::WINDOW)
        {
            return false;
        }
        if self.0.len() >= 1024 {
            self.0.retain(|_, at| at.elapsed() < Self::WINDOW);
        }
        if self.0.len() >= 1024 {
            self.0.clear();
        }
        self.0.insert(key, std::time::Instant::now());
        true
    }
}

/// Applies the rules to a new UDP/443 flow and logs it, as `tcp::relay` does for TLS. Without a
/// readable SNI the domain comes from DNS answers, or is the address itself; such flows are
/// logged only when blocked, since they need not be QUIC at all.
fn blocks_quic(
    opened: &quic::Opened,
    owner: &crate::policy::Owner,
    key: Key,
    reported: &mut Reported,
) -> bool {
    let ip = key.1.ip();
    let domain = opened
        .domain
        .clone()
        .or_else(|| crate::dns::reverse::lookup(owner.uid, ip))
        .unwrap_or_else(|| ip.to_string());
    let decision = crate::filter::current().matches(&domain, None, &owner.packages);
    let blocked = decision.as_ref().is_some_and(|d| d.blocked);
    if (blocked || opened.domain.is_some()) && reported.first(key) {
        crate::dns::event(
            domain,
            blocked,
            decision.map(|d| d.rule),
            false,
            owner.uid,
            "quic",
        );
    }
    blocked
}

/// UDP/443 is dropped without a look at the rules only for apps whose HTTPS is filtered, so they fall back to TCP where the
/// proxy can decrypt it. Every other app keeps HTTP/3, filtered by server name (`blocks_quic`).
/// Returns the reverse-looked-up domain for the event when the datagram is dropped.
fn drops_quic(owner: &crate::policy::Owner, original: SocketAddr) -> Option<Option<String>> {
    // GoodbyeDPI `-q`: with DPI circumvention on, HTTP/3 falls back to TCP, where it applies.
    if original.port() == 443 && !owner.bypass {
        let domain = crate::dns::reverse::lookup(owner.uid, original.ip());
        if crate::dpi::drops_quic(domain.as_deref()) {
            return Some(domain);
        }
    }
    if original.port() != 443
        || !crate::policy::current().block_quic
        || !crate::mitm::filters_app(owner)
    {
        return None;
    }
    let domain = crate::dns::reverse::lookup(owner.uid, original.ip());
    // A known host the proxy would not decrypt anyway (sensitive, pinned) keeps QUIC too.
    match &domain {
        Some(name) if !crate::mitm::eligible(name, owner) => None,
        _ => Some(domain),
    }
}

fn encode_reply(
    data: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> std::io::Result<Vec<u8>> {
    let builder = match (source, destination) {
        (SocketAddr::V4(a), SocketAddr::V4(b)) => {
            etherparse::PacketBuilder::ipv4(a.ip().octets(), b.ip().octets(), 64)
        }
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            etherparse::PacketBuilder::ipv6(a.ip().octets(), b.ip().octets(), 64)
        }
        _ => return Err(std::io::ErrorKind::InvalidInput.into()),
    }
    .udp(source.port(), destination.port());
    let mut packet = Vec::with_capacity(builder.size(data.len()));
    builder
        .write(&mut packet, data)
        .map_err(std::io::Error::other)?;
    Ok(packet)
}
