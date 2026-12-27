use super::*;

use crate::iface::socket_set::Offer;
use crate::socket::tcp::Socket;
use crate::wire::IpEndpoint;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        meta: PacketMeta,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        // The last ACK of a handshake that began with a SYN cookie is taken by a listening socket.
        // The first data of that connection carries the same numbers, so a segment with an ACK is
        // offered to the listening sockets only once no connection has taken it, and not at all
        // if the device says so.
        let offers: &[Offer] = match tcp_repr.ack_number {
            Some(_) if meta.connections_only => &[Offer::Connections],
            Some(_) => &[Offer::Connections, Offer::Listening],
            None => &[Offer::Both],
        };
        let local = IpEndpoint::new(dst_addr, tcp_repr.dst_port);
        let remote = IpEndpoint::new(src_addr, tcp_repr.src_port);
        sockets.settle();
        for offer in offers {
            let mut from = 0;
            while let Some(slot) = sockets.next_tcp(local, remote, *offer, from) {
                from = slot + 1;
                let Some(tcp_socket) = sockets
                    .item_mut(slot)
                    .and_then(|i| Socket::downcast_mut(&mut i.socket))
                else {
                    continue;
                };
                if tcp_socket.accepts(self, &ip_repr, &tcp_repr) {
                    let reply = tcp_socket.process(self, &ip_repr, &tcp_repr);
                    sockets.touch(slot);
                    return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
                }
            }
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
