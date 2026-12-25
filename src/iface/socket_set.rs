use core::fmt;
use managed::ManagedSlice;

#[cfg(feature = "alloc")]
use super::socket_index::SocketIndex;
use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};
#[cfg(feature = "alloc")]
use crate::time::Instant;
#[cfg(feature = "socket-tcp")]
use crate::wire::IpEndpoint;
#[cfg(feature = "alloc")]
use crate::{config::IFACE_MAX_ADDR_COUNT, wire::IpCidr};

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// No slot before this one is free.
    maybe_free: usize,
    #[cfg(feature = "alloc")]
    index: SocketIndex,
    /// The interface's addresses and IP MTU when egress last ran: a TCP socket's next step depends
    /// on them.
    #[cfg(feature = "alloc")]
    seen: (heapless::Vec<IpCidr, IFACE_MAX_ADDR_COUNT>, usize),
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        #[cfg(feature = "alloc")]
        let index = {
            let mut index = SocketIndex::default();
            for (slot, storage) in sockets.iter().enumerate() {
                if let Some(item) = &storage.inner {
                    index.add(slot, &item.socket);
                }
            }
            index
        };
        SocketSet {
            sockets,
            maybe_free: 0,
            #[cfg(feature = "alloc")]
            index,
            #[cfg(feature = "alloc")]
            seen: Default::default(),
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        let socket = socket.upcast();

        let first = self.maybe_free;
        let free = (first..self.sockets.len()).find(|i| self.sockets[*i].inner.is_none());
        let index = free.unwrap_or(self.sockets.len());
        #[cfg(feature = "alloc")]
        if free.is_some() || matches!(self.sockets, ManagedSlice::Owned(_)) {
            self.index.add(index, &socket);
        }
        self.maybe_free = index + 1;
        if free.is_some() {
            return put(index, &mut self.sockets[index], socket);
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        #[cfg(feature = "alloc")]
        if self.sockets[handle.0].inner.is_some() {
            self.index.touch(handle.0);
        }
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => {
                self.maybe_free = self.maybe_free.min(handle.0);
                #[cfg(feature = "alloc")]
                self.index.remove(handle.0);
                item.socket
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.touch_all();
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .map(|i| (i.meta.handle, &mut i.socket))
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    fn touch_all(&mut self) {
        #[cfg(feature = "alloc")]
        for (slot, storage) in self.sockets.iter().enumerate() {
            if storage.inner.is_some() {
                self.index.touch(slot);
            }
        }
    }

    /// The socket in `slot`, which is not touched: the caller answers for the index.
    pub(crate) fn item_mut(&mut self, slot: usize) -> Option<&mut Item<'a>> {
        self.sockets.get_mut(slot)?.inner.as_mut()
    }

    /// Shows each socket that is not a TCP one to `f`, in order, until it says `true`. Without
    /// `alloc` it is shown the TCP sockets too.
    #[allow(unused)] // unused depending on which sockets are enabled
    pub(crate) fn any_other(&mut self, mut f: impl FnMut(&mut Socket<'a>) -> bool) -> bool {
        #[cfg(feature = "alloc")]
        return self.index.others().any(|slot| {
            let item = self.sockets[slot].inner.as_mut();
            item.is_some_and(|i| f(&mut i.socket))
        });
        #[cfg(not(feature = "alloc"))]
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .any(|i| f(&mut i.socket))
    }

    /// The first socket that `f` says `true` to and that is not a TCP one.
    #[cfg(feature = "socket-dhcpv4")]
    pub(crate) fn find_other(
        &mut self,
        f: impl Fn(&Socket<'a>) -> bool,
    ) -> Option<&mut Socket<'a>> {
        let is = |storage: &SocketStorage<'a>| storage.inner.as_ref().is_some_and(|i| f(&i.socket));
        #[cfg(feature = "alloc")]
        let slot = self.index.others().find(|slot| is(&self.sockets[*slot]))?;
        #[cfg(not(feature = "alloc"))]
        let slot = self.sockets.iter().position(is)?;
        self.item_mut(slot).map(|i| &mut i.socket)
    }
}

/// Which TCP sockets a segment is offered to.
#[cfg(feature = "socket-tcp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offer {
    Connections,
    Listening,
    Both,
}

#[cfg(feature = "alloc")]
impl<'a> SocketSet<'a> {
    /// Files every TCP socket that may have changed under its connection again.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn settle(&mut self) {
        while let Some(slot) = self.index.take_stale() {
            if let Some(item) = &self.sockets[slot].inner {
                self.index.file(slot, &item.socket);
            }
        }
    }

    /// The first slot from `from` on whose TCP socket may take a segment from `remote` to `local`.
    /// [`Self::settle`] comes first.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn next_tcp(
        &self,
        local: IpEndpoint,
        remote: IpEndpoint,
        offer: Offer,
        from: usize,
    ) -> Option<usize> {
        #[cfg(test)]
        if self.index.visit_all {
            return (from..self.sockets.len()).find(|slot| match &self.sockets[*slot].inner {
                Some(Item {
                    socket: Socket::Tcp(s),
                    ..
                }) => offer == Offer::Both || s.is_listening() == (offer == Offer::Listening),
                _ => false,
            });
        }
        let connection = (offer != Offer::Listening)
            .then(|| self.index.connection((local, remote), from))
            .flatten();
        let listener = (offer != Offer::Connections)
            .then(|| self.index.listener(from))
            .flatten();
        match (connection, listener) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The socket in `slot` may have changed.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn touch(&mut self, slot: usize) {
        self.index.touch(slot);
    }

    /// Gets the sockets to visit at `now` ready for [`Self::next_due`].
    pub(crate) fn begin_egress(&mut self, now: Instant, addrs: &[IpCidr], ip_mtu: usize) {
        if self.seen.0[..] != *addrs || self.seen.1 != ip_mtu {
            // (It cannot fail: the interface keeps them in a list of the same size.)
            self.seen = (heapless::Vec::from_slice(addrs).unwrap_or_default(), ip_mtu);
            self.touch_all();
        }
        self.index.wake(now);
    }

    /// The first slot from `from` on that egress has to visit.
    pub(crate) fn next_due(&self, from: usize) -> Option<usize> {
        #[cfg(test)]
        if self.index.visit_all {
            return (from..self.sockets.len()).find(|slot| self.sockets[*slot].inner.is_some());
        }
        self.index.due(from)
    }

    /// The TCP socket in `slot` has nothing to do before `timer`, or before it is touched.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn rest(&mut self, slot: usize, timer: Option<Instant>) {
        self.index.rest(slot, timer);
    }

    /// The first time one of the sockets waits for that [`Self::due_items`] leaves out.
    pub(crate) fn next_timer(&self) -> Option<Instant> {
        self.index.next_timer()
    }

    /// The sockets that may have something to do now.
    pub(crate) fn due_items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        let mut from = 0;
        core::iter::from_fn(move || {
            let slot = self.next_due(from)?;
            from = slot + 1;
            Some(slot)
        })
        .filter_map(|slot| self.sockets[slot].inner.as_ref())
    }

    /// Visit every socket in every poll, to compare with.
    #[cfg(test)]
    pub(crate) fn visit_all(&mut self) {
        self.index.visit_all = true;
        self.touch_all();
    }
}

/// Without `alloc` there is no index: every socket is looked at every time.
#[cfg(not(feature = "alloc"))]
impl<'a> SocketSet<'a> {
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn settle(&mut self) {}

    #[cfg(feature = "socket-tcp")]
    pub(crate) fn next_tcp(
        &self,
        _local: IpEndpoint,
        _remote: IpEndpoint,
        offer: Offer,
        from: usize,
    ) -> Option<usize> {
        (from..self.sockets.len()).find(|slot| match &self.sockets[*slot].inner {
            Some(Item {
                socket: Socket::Tcp(s),
                ..
            }) => offer == Offer::Both || s.is_listening() == (offer == Offer::Listening),
            _ => false,
        })
    }

    #[cfg(feature = "socket-tcp")]
    pub(crate) fn touch(&mut self, _slot: usize) {}

    pub(crate) fn next_due(&self, from: usize) -> Option<usize> {
        (from..self.sockets.len()).find(|slot| self.sockets[*slot].inner.is_some())
    }

    pub(crate) fn due_items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.items()
    }
}
