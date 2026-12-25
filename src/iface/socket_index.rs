//! What a [`SocketSet`](super::SocketSet) knows about its sockets without looking at each of them.
//!
//! A TCP socket is looked up by its connection, and a poll only visits the TCP sockets that may
//! have something to do: those touched since they were last looked at, and those whose timer is
//! due. Sockets of the other kinds are few, and are visited every time.
//!
//! The rule that keeps this true: whoever may have changed a TCP socket says so with
//! [`SocketIndex::touch`]. Everything that hands out a `&mut` to one does.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::socket::Socket;
use crate::time::Instant;
#[cfg(feature = "socket-tcp")]
use crate::wire::IpEndpoint;

/// The local and the remote end of a connection.
#[cfg(feature = "socket-tcp")]
pub(crate) type Ends = (IpEndpoint, IpEndpoint);

/// Where one slot is filed.
#[derive(Debug, Default, Clone, Copy)]
struct Filed {
    #[cfg(feature = "socket-tcp")]
    ends: Option<Ends>,
    listening: bool,
    timer: Option<Instant>,
    /// Its connection or state may have changed since it was filed.
    stale: bool,
}

#[derive(Debug, Default)]
pub(crate) struct SocketIndex {
    slots: Vec<Filed>,
    /// Slots of sockets other than TCP ones.
    others: BTreeSet<usize>,
    #[cfg(feature = "socket-tcp")]
    connections: BTreeSet<(Ends, usize)>,
    listening: BTreeSet<usize>,
    /// TCP slots the next egress visits whatever the time.
    touched: BTreeSet<usize>,
    /// TCP slots that only wait for a time. None of them is in `touched`.
    timers: BTreeSet<(Instant, usize)>,
    /// TCP slots with `Filed::stale` set.
    stale: Vec<usize>,
    /// Visit every socket in every poll, to compare with.
    #[cfg(test)]
    pub(crate) visit_all: bool,
}

impl SocketIndex {
    /// Files a socket that was just put into `slot`.
    pub(crate) fn add(&mut self, slot: usize, socket: &Socket) {
        if self.slots.len() <= slot {
            self.slots.resize(slot + 1, Filed::default());
        }
        self.slots[slot] = Filed::default();
        if is_tcp(socket) {
            self.touch(slot);
        } else {
            self.others.insert(slot);
        }
    }

    /// Forgets the socket of `slot`.
    pub(crate) fn remove(&mut self, slot: usize) {
        self.unfile(slot);
        if let Some(at) = self.slots[slot].timer.take() {
            self.timers.remove(&(at, slot));
        }
        self.others.remove(&slot);
        self.touched.remove(&slot);
        // (A stale entry may stay in `stale`: `take_stale` skips a slot whose flag is off.)
        self.slots[slot].stale = false;
    }

    /// The socket of `slot` may have changed. Does nothing for one that is not a TCP socket.
    pub(crate) fn touch(&mut self, slot: usize) {
        if self.others.contains(&slot) {
            return;
        }
        let filed = &mut self.slots[slot];
        if !filed.stale {
            filed.stale = true;
            self.stale.push(slot);
        }
        if let Some(at) = filed.timer.take() {
            self.timers.remove(&(at, slot));
        }
        self.touched.insert(slot);
    }

    /// The next slot to file again with [`Self::file`], if any.
    pub(crate) fn take_stale(&mut self) -> Option<usize> {
        while let Some(slot) = self.stale.pop() {
            if core::mem::take(&mut self.slots[slot].stale) {
                return Some(slot);
            }
        }
        None
    }

    fn unfile(&mut self, slot: usize) {
        #[cfg(feature = "socket-tcp")]
        if let Some(ends) = self.slots[slot].ends.take() {
            self.connections.remove(&(ends, slot));
        }
        if core::mem::take(&mut self.slots[slot].listening) {
            self.listening.remove(&slot);
        }
    }

    /// Files the TCP socket of `slot` under its connection, or among the listening ones.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn file(&mut self, slot: usize, socket: &Socket) {
        let Socket::Tcp(socket) = socket else { return };
        let ends = socket.local_endpoint().zip(socket.remote_endpoint());
        let listening = socket.is_listening();
        let filed = &self.slots[slot];
        if filed.ends == ends && filed.listening == listening {
            return;
        }
        self.unfile(slot);
        self.slots[slot].ends = ends;
        self.slots[slot].listening = listening;
        if let Some(ends) = ends {
            self.connections.insert((ends, slot));
        }
        if listening {
            self.listening.insert(slot);
        }
    }

    /// The first slot from `from` on whose socket has the connection `ends`.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn connection(&self, ends: Ends, from: usize) -> Option<usize> {
        self.connections
            .range((ends, from)..=(ends, usize::MAX))
            .next()
            .map(|(_, slot)| *slot)
    }

    /// The first slot from `from` on whose socket is listening.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn listener(&self, from: usize) -> Option<usize> {
        self.listening.range(from..).next().copied()
    }

    /// The slots of the sockets that are not TCP ones.
    pub(crate) fn others(&self) -> impl Iterator<Item = usize> + '_ {
        self.others.iter().copied()
    }

    /// Every timer that is due at `now` makes its slot one to visit.
    pub(crate) fn wake(&mut self, now: Instant) {
        while let Some(&(at, slot)) = self.timers.first() {
            if at > now {
                break;
            }
            self.timers.pop_first();
            self.slots[slot].timer = None;
            self.touched.insert(slot);
        }
    }

    /// The first slot from `from` on that egress has to visit.
    pub(crate) fn due(&self, from: usize) -> Option<usize> {
        let first = |set: &BTreeSet<usize>| set.range(from..).next().copied();
        match (first(&self.touched), first(&self.others)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The TCP socket of `slot` was visited and has nothing to do before `timer` (`None`: before
    /// something touches it).
    pub(crate) fn rest(&mut self, slot: usize, timer: Option<Instant>) {
        #[cfg(test)]
        if self.visit_all {
            return;
        }
        if self.touched.remove(&slot)
            && let Some(at) = timer
        {
            self.slots[slot].timer = Some(at);
            self.timers.insert((at, slot));
        }
    }

    /// The first time a resting socket waits for.
    pub(crate) fn next_timer(&self) -> Option<Instant> {
        self.timers.first().map(|(at, _)| *at)
    }
}

fn is_tcp(_socket: &Socket) -> bool {
    #[cfg(feature = "socket-tcp")]
    return matches!(_socket, Socket::Tcp(_));
    #[cfg(not(feature = "socket-tcp"))]
    false
}

#[cfg(all(test, feature = "socket-tcp", feature = "proto-ipv4"))]
mod test {
    use super::*;
    use crate::iface::SocketSet;
    use crate::socket::tcp;
    use crate::wire::IpAddress;

    fn socket() -> Socket<'static> {
        let buffer = || tcp::SocketBuffer::new(std::vec![0; 8]);
        Socket::Tcp(tcp::Socket::new(buffer(), buffer()))
    }

    #[test]
    fn a_removed_socket_leaves_nothing_behind() {
        let end = |port| IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), port);
        let ends = (end(80), end(1000));
        let mut index = SocketIndex::default();
        index.add(0, &socket());
        index.rest(0, Some(Instant::from_secs(1)));
        index.slots[0].ends = Some(ends);
        index.slots[0].listening = true;
        index.connections.insert((ends, 0));
        index.listening.insert(0);
        assert_eq!(index.connection(ends, 0), Some(0));
        assert_eq!(index.listener(0), Some(0));
        assert_eq!(index.next_timer(), Some(Instant::from_secs(1)));

        index.remove(0);
        assert_eq!(index.connection(ends, 0), None);
        assert_eq!(index.listener(0), None);
        assert_eq!(index.next_timer(), None);
        assert_eq!(index.due(0), None);
        assert_eq!(index.take_stale(), None);
    }

    #[test]
    fn a_new_socket_gets_the_first_free_slot() {
        let add = |set: &mut SocketSet<'static>| {
            let buffer = || tcp::SocketBuffer::new(std::vec![0; 8]);
            set.add(tcp::Socket::new(buffer(), buffer()))
        };
        let mut set = SocketSet::new(Vec::new());
        let handles: Vec<_> = (0..5).map(|_| add(&mut set)).collect();
        set.remove(handles[3]);
        set.remove(handles[1]);
        assert_eq!(add(&mut set), handles[1]);
        assert_eq!(add(&mut set), handles[3]);
        assert!(!handles.contains(&add(&mut set)));
    }
}
