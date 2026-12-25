//! A socket set that only visits the sockets with something to do must behave, frame for frame,
//! like one that visits them all.

use std::collections::VecDeque;
use std::vec::Vec;

use crate::iface::{Config, Interface, SocketHandle, SocketSet};
use crate::phy::{self, Device, DeviceCapabilities, Medium};
use crate::socket::{tcp, udp};
use crate::time::{Duration, Instant};
use crate::wire::{EthernetAddress, IpAddress, IpCidr, IpEndpoint};

/// One end of a wire that takes `room` frames before it is full.
struct End {
    incoming: VecDeque<Vec<u8>>,
    outgoing: Vec<Vec<u8>>,
    room: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = std::vec![0; len];
        let r = f(&mut frame);
        self.0.push(frame);
        r
    }
}

impl Device for End {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.incoming.pop_front()?;
        Some((Rx(frame), Tx(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.outgoing.len() < self.room).then_some(Tx(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        DeviceCapabilities {
            max_transmission_unit: 1514,
            medium: Medium::Ethernet,
            ..Default::default()
        }
    }
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

struct Host {
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: Vec<SocketHandle>,
    udp: SocketHandle,
    end: End,
}

const PORT: u16 = 80;

fn address(n: u8) -> IpAddress {
    IpAddress::v4(10, 0, 0, n)
}

fn tcp_socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(std::vec![0; 3000]);
    tcp::Socket::new(buffer(), buffer())
}

impl Host {
    fn new(n: u8, seed: u64, tcp: usize, visit_all: bool) -> Self {
        let mut end = End {
            incoming: VecDeque::new(),
            outgoing: Vec::new(),
            room: 4,
        };
        let mut config = Config::new(EthernetAddress([2, 0, 0, 0, 0, n]).into());
        config.random_seed = seed ^ u64::from(n);
        let mut iface = Interface::new(config, &mut end, Instant::ZERO);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(address(n), 24)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        if visit_all {
            sockets.visit_all();
        }
        let buffer =
            || udp::PacketBuffer::new(std::vec![udp::PacketMetadata::EMPTY; 4], std::vec![0; 400]);
        let mut udp = udp::Socket::new(buffer(), buffer());
        udp.bind(9).unwrap();
        // (In the middle, so that egress has to keep its order.)
        let mut handles: Vec<_> = (0..tcp / 2).map(|_| sockets.add(tcp_socket())).collect();
        let udp = sockets.add(udp);
        handles.extend((tcp / 2..tcp).map(|_| sockets.add(tcp_socket())));
        Self {
            iface,
            sockets,
            tcp: handles,
            udp,
            end,
        }
    }

    /// Something an application does to one of its sockets.
    fn act(&mut self, rng: &mut Rng, server: bool, port: &mut u16) {
        let at = rng.below(self.tcp.len());
        let handle = self.tcp[at];
        let peer = address(if server { 2 } else { 1 });
        match rng.below(24) {
            0 => {
                // The slot is free for whichever socket comes next.
                self.sockets.remove(handle);
                self.tcp[at] = self.sockets.add(tcp_socket());
            }
            1 => self.sockets.get_mut::<tcp::Socket>(handle).abort(),
            2 | 3 => self.sockets.get_mut::<tcp::Socket>(handle).close(),
            4 => {
                let seconds = rng.below(4) as u64;
                let time = (seconds > 0).then(|| Duration::from_secs(seconds));
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                socket.set_timeout(time.map(|t| t * 4));
                socket.set_keep_alive(time);
            }
            5 => {
                let to = IpEndpoint::new(peer, 9);
                let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
                let _ = socket.send_slice(b"hello", to);
                let _ = socket.recv();
            }
            6 => {
                for (at, socket) in self.sockets.iter_mut() {
                    if let crate::socket::Socket::Tcp(socket) = socket
                        && at == handle
                    {
                        let _ = socket.send_slice(b"through iter_mut");
                    }
                }
            }
            7..=12 => {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if server {
                    let _ = socket.listen(PORT);
                } else if !socket.is_open() {
                    *port += 1;
                    let _ = socket.connect(self.iface.context(), (peer, PORT), 1000 + *port % 40);
                }
            }
            13..=18 => {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if socket.can_send() {
                    let _ = socket.send_slice(&std::vec![7; 1 + rng.below(2500)]);
                }
            }
            _ => {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if socket.can_recv() {
                    let _ = socket.recv(|data| (data.len(), ()));
                }
            }
        }
    }

    fn poll(&mut self, now: Instant, trace: &mut Vec<Seen>) -> Vec<Vec<u8>> {
        // Up to three polls, as a driver whose ring was full does.
        let mut sent = Vec::new();
        for _ in 0..3 {
            let changed = self.iface.poll(now, &mut self.end, &mut self.sockets);
            trace.push(Seen::Poll(
                changed == crate::iface::PollResult::SocketStateChanged,
            ));
            let full = self.end.outgoing.len() >= self.end.room;
            sent.append(&mut self.end.outgoing);
            if !full {
                break;
            }
        }
        trace.extend(sent.iter().cloned().map(Seen::Frame));
        trace.push(Seen::PollAt(self.iface.poll_at(now, &self.sockets)));
        for handle in &self.tcp {
            let socket = self.sockets.get::<tcp::Socket>(*handle);
            trace.push(Seen::State(
                socket.state(),
                socket.recv_queue(),
                socket.send_queue(),
            ));
        }
        sent
    }
}

#[derive(Debug, PartialEq)]
enum Seen {
    Poll(bool),
    Frame(Vec<u8>),
    PollAt(Option<Instant>),
    State(tcp::State, usize, usize),
}

/// Everything two hosts do in `steps` steps of random use of a wire that loses frames.
fn run(seed: u64, steps: usize, visit_all: bool) -> Vec<Seen> {
    let mut rng = Rng(seed);
    let mut now = Instant::ZERO;
    let mut port = 0;
    let mut hosts = [
        Host::new(1, seed, 12, visit_all),
        Host::new(2, seed, 9, visit_all),
    ];
    let mut trace = Vec::new();
    for step in 0..steps {
        for (n, host) in hosts.iter_mut().enumerate() {
            for _ in 0..rng.below(4) {
                host.act(&mut rng, n == 0, &mut port);
            }
        }
        if step % 500 == 499 {
            // The client's address goes, and is back a little later.
            hosts[1]
                .iface
                .update_ip_addrs(|a| a[0] = IpCidr::new(address(3), 24));
        } else if step % 500 == 20 {
            hosts[1]
                .iface
                .update_ip_addrs(|a| a[0] = IpCidr::new(address(2), 24));
        }
        for n in 0..2 {
            let sent = hosts[n].poll(now, &mut trace);
            for frame in sent {
                if !rng.one_in(12) {
                    hosts[1 - n].end.incoming.push_back(frame);
                }
            }
        }
        now += Duration::from_millis(match rng.below(40) {
            0 => 12_000,
            1..=6 => rng.below(1_200) as u64,
            _ => rng.below(30) as u64,
        });
    }
    trace
}

#[test]
fn the_index_changes_nothing_that_can_be_seen() {
    for seed in 1..=40 {
        let (all, index) = (run(seed, 1_500, true), run(seed, 1_500, false));
        let first = all.iter().zip(&index).position(|(a, b)| a != b);
        assert!(
            first.is_none() && all.len() == index.len(),
            "seed {seed}: at {first:?}, all {:?}, index {:?}",
            first.map(|i| &all[i]),
            first.map(|i| &index[i]),
        );
        let frames = all.iter().filter(|s| matches!(s, Seen::Frame(_))).count();
        let open = all
            .iter()
            .filter(|s| matches!(s, Seen::State(tcp::State::Established, ..)))
            .count();
        assert!(
            frames > 500 && open > 500,
            "seed {seed} is too quiet: {frames}, {open}"
        );
    }
}

/// A client that saw no answer to its SYN sends it again. The connection it already opened takes
/// it, not the next listening socket.
#[test]
fn a_repeated_syn_reaches_the_connection_it_opened() {
    let mut server = Host::new(1, 1, 2, false);
    let mut client = Host::new(2, 1, 2, false);
    let [first, second] = [server.tcp[0], server.tcp[1]];
    for handle in [first, second] {
        let socket = server.sockets.get_mut::<tcp::Socket>(handle);
        socket.listen(PORT).unwrap();
    }
    let socket = client.sockets.get_mut::<tcp::Socket>(client.tcp[0]);
    let to = (address(1), PORT);
    socket.connect(client.iface.context(), to, 1000).unwrap();

    let state = |host: &Host, handle| host.sockets.get::<tcp::Socket>(handle).state();
    let mut last = Vec::new();
    for ms in 0..10 {
        let now = Instant::from_millis(ms);
        for frame in client.poll(now, &mut Vec::new()) {
            last.clone_from(&frame);
            server.end.incoming.push_back(frame);
        }
        let answers = server.poll(now, &mut Vec::new());
        if state(&server, first) == tcp::State::SynReceived {
            break;
        }
        client.end.incoming.extend(answers);
    }
    assert_eq!(state(&server, first), tcp::State::SynReceived);

    server.end.incoming.push_back(last);
    server.poll(Instant::from_millis(20), &mut Vec::new());
    assert_eq!(state(&server, first), tcp::State::SynReceived);
    assert_eq!(state(&server, second), tcp::State::Listen);
}
