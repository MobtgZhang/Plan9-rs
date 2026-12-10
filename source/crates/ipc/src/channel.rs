//! Channel API re-exports and wrappers
//!
//! This module provides a clean API for the channel implementation.

pub use super::channel_impl::{
    alt, chan, chanclose, chancreate, chaninit, chanisclosed, nbrecv, nbrecvul, nbsend,
    nbsendul, recv, recvp, recvul, select, send, sendp, sendul, AltEntry, AltOpType, ChanState, Channel,
    ChannelError,
};

// Re-export rendezvous functions
pub use super::rendez::_threadrendezvous;
