//! Typed, process-local channels with Plan 9-style selection.

use alloc::{collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use spin::Mutex;

use crate::rendez::{kernel_backend, RendezvousError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChanState {
    None = 0,
    Alt = 1,
    Send = 2,
    Recv = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AltOpType {
    End = 0,
    Send = 1,
    Recv = 2,
    Noblk = 3,
    Nop = 4,
}

impl AltOpType {
    pub fn opposite(self) -> Self {
        match self {
            Self::Send => Self::Recv,
            Self::Recv => Self::Send,
            _ => self,
        }
    }
}

static MATCH_LOCK: Mutex<()> = Mutex::new(());
static NEXT_FIRST: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    Closed,
    WouldBlock,
    NoCases,
    Runtime(RendezvousError),
}

type Transfer<T> = Result<Option<T>, ChannelError>;

struct Selection<T> {
    event: AtomicI32,
    result: Mutex<Option<(usize, Transfer<T>)>>,
}

struct Waiter<T> {
    selection: Arc<Selection<T>>,
    index: usize,
    value: Option<T>,
}

impl<T> Waiter<T> {
    fn pending(&self) -> bool {
        self.selection.result.lock().is_none()
    }

    fn complete(self, result: Transfer<T>) {
        let mut slot = self.selection.result.lock();
        let should_wake = if slot.is_none() {
            *slot = Some((self.index, result));
            true
        } else {
            false
        };
        drop(slot);
        if should_wake {
            (kernel_backend().expect("registered channel waiter has a backend").semaphore_release)(
                &self.selection.event,
            )
            .expect("release of a live channel event must succeed");
        }
    }
}

struct State<T> {
    buffer: VecDeque<T>,
    senders: VecDeque<Waiter<T>>,
    receivers: VecDeque<Waiter<T>>,
    closed: bool,
}

/// A bounded FIFO. Capacity zero transfers directly between distinct calls.
/// Values are `Copy` to permit retrying a send without transferring ownership
/// until it commits. Sharing between threads additionally requires `T: Send`.
pub struct Channel<T = usize> {
    pub e: usize,
    pub s: usize,
    capacity: AtomicUsize,
    state: Mutex<State<T>>,
}

impl<T: Copy> Channel<T> {
    pub const fn new() -> Self {
        Self::with_capacity(0)
    }

    pub const fn with_capacity(capacity: usize) -> Self {
        Self {
            e: core::mem::size_of::<T>(),
            s: capacity,
            capacity: AtomicUsize::new(capacity),
            state: Mutex::new(State {
                buffer: VecDeque::new(),
                senders: VecDeque::new(),
                receivers: VecDeque::new(),
                closed: false,
            }),
        }
    }

    pub fn init(&mut self, elemsize: usize, capacity: usize) -> bool {
        if elemsize != core::mem::size_of::<T>() || elemsize == 0 {
            return false;
        }
        self.e = elemsize;
        self.s = capacity;
        self.capacity.store(capacity, Ordering::Release);
        let state = self.state.get_mut();
        state.buffer.clear();
        state.senders.clear();
        state.receivers.clear();
        state.closed = false;
        true
    }

    pub fn len(&self) -> usize {
        self.state.lock().buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    /// Reject new sends, wake waiters, and leave buffered values readable.
    pub fn close(&self) -> bool {
        let _matching = MATCH_LOCK.lock();
        let mut state = self.state.lock();
        if state.closed {
            return false;
        }
        state.closed = true;
        let mut waiters = state.senders.drain(..).collect::<alloc::vec::Vec<_>>();
        waiters.extend(state.receivers.drain(..));
        drop(state);
        for waiter in waiters {
            waiter.complete(Err(ChannelError::Closed));
        }
        true
    }

    pub fn send(&self, value: T) -> Result<(), ChannelError> {
        select(&mut [AltEntry::Send(self, value)]).map(|_| ())
    }

    pub fn try_send(&self, value: T) -> Result<(), ChannelError> {
        match select(&mut [AltEntry::Send(self, value), AltEntry::Default])? {
            0 => Ok(()),
            _ => Err(ChannelError::WouldBlock),
        }
    }

    pub fn recv(&self) -> Result<T, ChannelError> {
        let mut value = None;
        select(&mut [AltEntry::Recv(self, &mut value)])?;
        value.ok_or(ChannelError::WouldBlock)
    }

    pub fn try_recv(&self) -> Result<T, ChannelError> {
        let mut value = None;
        select(&mut [AltEntry::Recv(self, &mut value), AltEntry::Default])?;
        value.ok_or(ChannelError::WouldBlock)
    }

    fn try_transfer(&self, value: Option<T>) -> Transfer<T> {
        let mut state = self.state.lock();
        if let Some(value) = value {
            if state.closed {
                return Err(ChannelError::Closed);
            }
            if let Some(receiver) = pop_pending(&mut state.receivers) {
                drop(state);
                receiver.complete(Ok(Some(value)));
            } else if state.buffer.len() < self.capacity.load(Ordering::Acquire) {
                state.buffer.push_back(value);
            } else {
                return Err(ChannelError::WouldBlock);
            }
            return Ok(None);
        }

        if let Some(value) = state.buffer.pop_front() {
            if let Some(sender) = pop_pending(&mut state.senders) {
                if let Some(sender_value) = sender.value {
                    state.buffer.push_back(sender_value);
                }
                drop(state);
                sender.complete(Ok(None));
            }
            return Ok(Some(value));
        }
        if let Some(sender) = pop_pending(&mut state.senders) {
            let value = sender.value;
            drop(state);
            sender.complete(Ok(None));
            return Ok(value);
        }
        Err(if state.closed { ChannelError::Closed } else { ChannelError::WouldBlock })
    }
}

fn pop_pending<T>(queue: &mut VecDeque<Waiter<T>>) -> Option<Waiter<T>> {
    while let Some(waiter) = queue.pop_front() {
        if waiter.pending() {
            return Some(waiter);
        }
    }
    None
}

pub enum AltEntry<'a, T> {
    Send(&'a Channel<T>, T),
    Recv(&'a Channel<T>, &'a mut Option<T>),
    Default,
    Disabled,
}

impl<T: Copy> AltEntry<'_, T> {
    fn operation(&self) -> Option<(&Channel<T>, Option<T>)> {
        match self {
            Self::Send(channel, value) => Some((channel, Some(*value))),
            Self::Recv(channel, _) => Some((channel, None)),
            _ => None,
        }
    }
}

/// Select one of the cases. A default is selected only when no operation
/// can complete immediately. A closed operation returns `Closed` unless
/// another case can succeed; receive outputs change only on success.
pub fn select<T: Copy>(cases: &mut [AltEntry<'_, T>]) -> Result<usize, ChannelError> {
    if cases.is_empty() {
        return Err(ChannelError::NoCases);
    }
    let matching = MATCH_LOCK.lock();
    let first = NEXT_FIRST.fetch_add(1, Ordering::Relaxed) % cases.len();
    let mut default = None;
    let mut open = false;
    let mut closed = false;
    for index in (first..cases.len()).chain(0..first) {
        match cases[index].operation() {
            Some((channel, value)) => match channel.try_transfer(value) {
                Ok(value) => return finish_case(cases, index, Ok(value)),
                Err(ChannelError::WouldBlock) => open = true,
                Err(ChannelError::Closed) => closed = true,
                Err(error) => return Err(error),
            },
            None if matches!(cases[index], AltEntry::Default) => {
                default = Some(default.map_or(index, |previous: usize| previous.min(index)));
            }
            None => {}
        }
    }
    if let Some(index) = default {
        if open || !closed {
            return Ok(index);
        }
    }
    if closed {
        return Err(ChannelError::Closed);
    }
    if !open {
        return Err(ChannelError::NoCases);
    }

    let backend = kernel_backend().map_err(ChannelError::Runtime)?;
    let selection = Arc::new(Selection { event: AtomicI32::new(0), result: Mutex::new(None) });
    for (index, case) in cases.iter().enumerate() {
        if let Some((channel, value)) = case.operation() {
            let mut state = channel.state.lock();
            let queue = if value.is_some() { &mut state.senders } else { &mut state.receivers };
            queue.push_back(Waiter { selection: Arc::clone(&selection), index, value });
        }
    }
    drop(matching);

    let wait = (backend.semaphore_wait)(&selection.event, None);
    let _matching = MATCH_LOCK.lock();
    for case in cases.iter() {
        if let Some((channel, value)) = case.operation() {
            let mut state = channel.state.lock();
            let queue = if value.is_some() { &mut state.senders } else { &mut state.receivers };
            queue.retain(|entry| !Arc::ptr_eq(&entry.selection, &selection));
        }
    }
    let result = selection.result.lock().take();
    if let Some((index, result)) = result {
        finish_case(cases, index, result)
    } else {
        Err(wait.err().map_or(ChannelError::WouldBlock, ChannelError::Runtime))
    }
}

fn finish_case<T>(cases: &mut [AltEntry<'_, T>], index: usize, result: Transfer<T>) -> Result<usize, ChannelError> {
    let value = result?;
    if let AltEntry::Recv(_, output) = &mut cases[index] {
        **output = value;
    }
    Ok(index)
}

pub use select as alt;

pub fn chancreate<T: Copy>(elemsize: usize, capacity: usize) -> Option<Channel<T>> {
    if elemsize != core::mem::size_of::<T>() || elemsize == 0 {
        return None;
    }
    Some(Channel::with_capacity(capacity))
}

pub fn chaninit<T: Copy>(channel: &mut Channel<T>, elemsize: usize, capacity: usize) -> i32 {
    i32::from(channel.init(elemsize, capacity))
}

pub fn chanclose<T: Copy>(channel: &Channel<T>) -> i32 {
    if channel.close() { 0 } else { -1 }
}

pub fn chanisclosed<T: Copy>(channel: &Channel<T>) -> bool {
    channel.is_closed()
}

pub fn send<T: Copy>(channel: &Channel<T>, value: &T) -> bool {
    channel.send(*value).is_ok()
}

pub fn recv<T: Copy>(channel: &Channel<T>, value: &mut T) -> bool {
    match channel.recv() {
        Ok(received) => { *value = received; true }
        Err(_) => false,
    }
}

pub fn nbsend<T: Copy>(channel: &Channel<T>, value: &T) -> bool {
    channel.try_send(*value).is_ok()
}

pub fn nbrecv<T: Copy>(channel: &Channel<T>, value: &mut T) -> bool {
    match channel.try_recv() {
        Ok(received) => { *value = received; true }
        Err(_) => false,
    }
}

pub fn sendul(channel: &Channel<usize>, value: usize) -> bool { send(channel, &value) }
pub fn recvul(channel: &Channel<usize>) -> Option<usize> { channel.recv().ok() }
pub fn nbsendul(channel: &Channel<usize>, value: usize) -> bool { nbsend(channel, &value) }
pub fn nbrecvul(channel: &Channel<usize>) -> Option<usize> { channel.try_recv().ok() }
pub fn sendp(channel: &Channel<*mut u8>, value: *mut u8) -> bool { send(channel, &value) }
pub fn recvp(channel: &Channel<*mut u8>) -> Option<*mut u8> { channel.recv().ok() }

pub fn chan<T: Copy>(capacity: usize) -> Option<Channel<T>> {
    Some(Channel::with_capacity(capacity))
}

#[cfg(test)]
mod tests {
    use super::{select, AltEntry, Channel, ChannelError};

    #[test]
    fn buffered_channel_preserves_fifo_and_backpressure() {
        let channel = Channel::with_capacity(2);
        assert_eq!(channel.try_send(11), Ok(()));
        assert_eq!(channel.try_send(12), Ok(()));
        assert_eq!(channel.try_send(13), Err(ChannelError::WouldBlock));
        assert_eq!(channel.try_recv(), Ok(11));
        assert_eq!(channel.try_recv(), Ok(12));
        assert_eq!(channel.try_recv(), Err(ChannelError::WouldBlock));
    }

    #[test]
    fn zero_capacity_channel_only_transfers_to_a_waiter() {
        let channel = Channel::with_capacity(0);
        assert_eq!(channel.try_send(21), Err(ChannelError::WouldBlock));
        assert_eq!(channel.try_recv(), Err(ChannelError::WouldBlock));
    }

    #[test]
    fn close_rejects_sends_and_preserves_buffered_values() {
        let channel = Channel::with_capacity(1);
        assert_eq!(channel.try_send(31), Ok(()));
        channel.close();
        assert_eq!(channel.try_send(32), Err(ChannelError::Closed));
        assert_eq!(channel.try_recv(), Ok(31));
        assert_eq!(channel.try_recv(), Err(ChannelError::Closed));
    }

    #[test]
    fn alt_chooses_ready_case_or_default_without_mutating_other_outputs() {
        let ready = Channel::with_capacity(1);
        let empty = Channel::with_capacity(1);
        assert_eq!(ready.try_send(41), Ok(()));
        let mut first = None;
        let mut second = None;
        assert_eq!(select(&mut [
            AltEntry::Recv(&empty, &mut first),
            AltEntry::Recv(&ready, &mut second),
            AltEntry::Default,
        ]), Ok(1));
        assert_eq!(first, None);
        assert_eq!(second, Some(41));
        assert_eq!(select(&mut [
            AltEntry::Recv(&empty, &mut first),
            AltEntry::Default,
        ]), Ok(1));
    }

    #[test]
    fn legacy_function_names_keep_typed_copy_contract() {
        let mut channel = Channel::<usize>::new();
        assert_eq!(super::chaninit(&mut channel, core::mem::size_of::<usize>(), 2), 1);
        assert!(super::nbsendul(&channel, 51));
        assert_eq!(super::nbrecvul(&channel), Some(51));
        assert_eq!(super::chanclose(&channel), 0);
        assert_eq!(super::chanclose(&channel), -1);
        assert!(super::chancreate::<u8>(core::mem::size_of::<usize>(), 1).is_none());
    }
}
