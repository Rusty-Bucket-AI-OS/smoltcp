#[cfg(all(
    feature = "alloc",
    feature = "medium-ethernet",
    feature = "proto-ipv4",
    feature = "socket-tcp",
    feature = "socket-udp"
))]
mod index;
#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[allow(unused)]
use std::vec::Vec;

use crate::tests::setup;

use rstest::*;

use super::*;

use crate::iface::Interface;
use crate::phy::ChecksumCapabilities;
#[cfg(feature = "alloc")]
use crate::phy::Loopback;
use crate::time::Instant;

#[allow(unused)]
fn fill_slice(s: &mut [u8], val: u8) {
    for x in s.iter_mut() {
        *x = val
    }
}

#[allow(unused)]
fn recv_all(device: &mut crate::tests::TestingDevice, timestamp: Instant) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    while let Some(pkt) = device.tx_queue.pop_front() {
        pkts.push(pkt)
    }
    pkts
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MockTxToken;

impl TxToken for MockTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut junk = [0; 1536];
        f(&mut junk[..len])
    }
}

#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
#[cfg(all(feature = "medium-ip", feature = "medium-ethernet", feature = "alloc"))]
fn test_new_panic() {
    let mut device = Loopback::new(Medium::Ethernet);
    let config = Config::new(HardwareAddress::Ip);
    Interface::new(config, &mut device, Instant::ZERO);
}

#[cfg(feature = "socket-udp")]
#[rstest]
#[case::ip(Medium::Ip)]
#[cfg(feature = "medium-ip")]
#[case::ethernet(Medium::Ethernet)]
#[cfg(feature = "medium-ethernet")]
#[case::ieee802154(Medium::Ieee802154)]
#[cfg(feature = "medium-ieee802154")]
fn test_handle_udp_broadcast(#[case] medium: Medium) {
    use crate::socket::udp;
    use crate::wire::IpEndpoint;

    static UDP_PAYLOAD: [u8; 5] = [0x48, 0x65, 0x6c, 0x6c, 0x6f];

    let (mut iface, mut sockets, _device) = setup(medium);

    let rx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);
    let tx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);

    let udp_socket = udp::Socket::new(rx_buffer, tx_buffer);

    let mut udp_bytes = vec![0u8; 13];
    let mut packet = UdpPacket::new_unchecked(&mut udp_bytes);

    let socket_handle = sockets.add(udp_socket);

    #[cfg(feature = "proto-ipv6")]
    let src_ip = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let src_ip = Ipv4Address::new(0x7f, 0x00, 0x00, 0x02);

    let udp_repr = UdpRepr {
        src_port: 67,
        dst_port: 68,
    };

    #[cfg(feature = "proto-ipv6")]
    let ip_repr = IpRepr::Ipv6(Ipv6Repr {
        src_addr: src_ip,
        dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let ip_repr = IpRepr::Ipv4(Ipv4Repr {
        src_addr: src_ip,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    let dst_addr = ip_repr.dst_addr();

    // Bind the socket to port 68
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert_eq!(socket.bind(68), Ok(()));
    assert!(!socket.can_recv());
    assert!(socket.can_send());

    udp_repr.emit(
        &mut packet,
        &ip_repr.src_addr(),
        &ip_repr.dst_addr(),
        UDP_PAYLOAD.len(),
        |buf| buf.copy_from_slice(&UDP_PAYLOAD),
        &ChecksumCapabilities::default(),
    );

    // Packet should be handled by bound UDP socket
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr,
            packet.into_inner(),
        ),
        None
    );

    // Make sure the payload to the UDP packet processed by process_udp is
    // appended to the bound sockets rx_buffer
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(socket.can_recv());
    assert_eq!(
        socket.recv(),
        Ok((
            &UDP_PAYLOAD[..],
            udp::UdpMetadata {
                local_address: Some(dst_addr),
                ..IpEndpoint::new(src_ip.into(), 67).into()
            }
        ))
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv6"))]
pub fn tcp_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];

    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            },
            IpPayload::Tcp(TcpRepr {
                src_port: 4243,
                dst_port: 4242,
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(-10000)),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            })
        ))
    );
    // Unspecified destination address.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::UNSPECIFIED.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            PacketMeta::default(),
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::UNSPECIFIED,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_listen_drops_unspecified_src() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);

    let tcp_socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    );
    let handle = sockets.add(tcp_socket);
    sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

    let tcp = TcpRepr {
        src_port: 65000,
        dst_port: 1234,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(0),
        ack_number: None,
        window_len: 1024,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv4Address::UNSPECIFIED.into(),
        &Ipv4Address::new(127, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    let reply = iface.inner.process_tcp(
        &mut sockets,
        PacketMeta::default(),
        false,
        IpRepr::Ipv4(Ipv4Repr {
            src_addr: Ipv4Address::UNSPECIFIED,
            dst_addr: Ipv4Address::new(127, 0, 0, 1),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        &tcp_bytes,
    );

    assert_eq!(reply, None);
    assert!(sockets.get_mut::<tcp::Socket>(handle).is_listening());
}

/// The first data of a connection made with a SYN cookie acknowledges the cookie, as the last ACK
/// of the handshake did. It must reach the connection, wherever in the set a listening socket is.
#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
fn tcp_cookie_listener_leaves_data_to_its_connection() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let [before, connection, after] = [(); 3].map(|()| {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64]),
            tcp::SocketBuffer::new(vec![0; 64]),
        );
        socket.set_syn_cookies(Some([7; 16]));
        sockets.add(socket)
    });

    let client = Ipv4Address::new(127, 0, 0, 2);
    let server = Ipv4Address::new(127, 0, 0, 1);
    let isn = TcpSeqNumber(1000);
    let mut segment = |sockets: &mut SocketSet, control, seq_number, ack_number, payload| {
        let tcp = TcpRepr {
            src_port: 65000,
            dst_port: 1234,
            control,
            seq_number,
            ack_number,
            window_len: 1024,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut tcp_bytes),
            &client.into(),
            &server.into(),
            &ChecksumCapabilities::default(),
        );
        let ip_repr = IpRepr::Ipv4(Ipv4Repr {
            src_addr: client,
            dst_addr: server,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        });
        let reply =
            iface
                .inner
                .process_tcp(sockets, PacketMeta::default(), false, ip_repr, &tcp_bytes);
        reply.map(|packet| match packet.payload() {
            IpPayload::Tcp(tcp) => (tcp.control, tcp.seq_number),
            _ => unreachable!(),
        })
    };

    // The connection is made while only its socket listens; then the others do too.
    sockets
        .get_mut::<tcp::Socket>(connection)
        .listen(1234)
        .unwrap();
    let (control, cookie) = segment(&mut sockets, TcpControl::Syn, isn, None, &[]).unwrap();
    assert_eq!(control, TcpControl::Syn);
    segment(
        &mut sockets,
        TcpControl::None,
        isn + 1,
        Some(cookie + 1),
        &[],
    );
    assert_eq!(
        sockets.get::<tcp::Socket>(connection).state(),
        tcp::State::Established
    );
    for handle in [before, after] {
        sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();
    }

    segment(
        &mut sockets,
        TcpControl::Psh,
        isn + 1,
        Some(cookie + 1),
        b"hello",
    );
    for handle in [before, after] {
        assert!(sockets.get::<tcp::Socket>(handle).is_listening());
    }
    let mut data = [0; 8];
    let socket = sockets.get_mut::<tcp::Socket>(connection);
    assert_eq!(socket.recv_slice(&mut data), Ok(5));
    assert_eq!(&data[..5], b"hello");
}

/// A segment the device marks as only for a connection there is already is never checked as a SYN
/// cookie, good as the cookie in it may be. The connection still gets such segments.
#[rstest]
#[case::ipv4(Ipv4Address::new(127, 0, 0, 2).into(), Ipv4Address::new(127, 0, 0, 1).into())]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
#[cfg_attr(
    feature = "proto-ipv6",
    case::ipv6(
        Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).into(),
        Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).into()
    )
)]
fn tcp_cookie_in_a_segment_for_connections_only(
    #[case] client: IpAddress,
    #[case] server: IpAddress,
) {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    );
    socket.set_syn_cookies(Some([7; 16]));
    socket.listen(1234).unwrap();
    let handle = sockets.add(socket);

    let isn = TcpSeqNumber(1000);
    let mut segment = |sockets: &mut SocketSet, only, control, seq, ack, payload| {
        let tcp = TcpRepr {
            src_port: 65000,
            dst_port: 1234,
            control,
            seq_number: seq,
            ack_number: ack,
            window_len: 1024,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let mut bytes = vec![0u8; tcp.buffer_len()];
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut bytes),
            &client,
            &server,
            &ChecksumCapabilities::default(),
        );
        let ip_repr = IpRepr::new(client, server, IpProtocol::Tcp, bytes.len(), 64);
        let meta = PacketMeta {
            connections_only: only,
            ..Default::default()
        };
        let reply = iface
            .inner
            .process_tcp(sockets, meta, false, ip_repr, &bytes);
        reply.map(|packet| match packet.payload() {
            IpPayload::Tcp(tcp) => (tcp.control, tcp.seq_number),
            _ => unreachable!(),
        })
    };

    // A request has no ACK, so the mark changes nothing for it.
    let (control, cookie) = segment(&mut sockets, true, TcpControl::Syn, isn, None, &[]).unwrap();
    assert_eq!(control, TcpControl::Syn);

    let ack = Some(cookie + 1);
    let reply = segment(&mut sockets, true, TcpControl::None, isn + 1, ack, &[]);
    assert_eq!(reply.map(|(control, _)| control), Some(TcpControl::Rst));
    assert!(sockets.get::<tcp::Socket>(handle).is_listening());

    segment(&mut sockets, false, TcpControl::None, isn + 1, ack, &[]);
    segment(&mut sockets, true, TcpControl::Psh, isn + 1, ack, b"hello");
    let socket = sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(socket.state(), tcp::State::Established);
    let mut data = [0; 8];
    assert_eq!(socket.recv_slice(&mut data), Ok(5));
    assert_eq!(&data[..5], b"hello");
}
