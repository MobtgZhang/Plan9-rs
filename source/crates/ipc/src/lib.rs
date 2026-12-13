//! IPC
//!
//! Inter-process and inter-thread communication primitives for Plan 9 style
//! threading. Includes channels, rendezvous, pipes, message passing.

#![no_std]

extern crate alloc;
extern crate plan9_common;

// Submodules
pub mod pipe;
pub mod msg;
pub mod rendez;
pub mod channel;
pub mod channel_impl;
pub mod thread;
pub mod note;
pub mod context;
pub mod sched_impl;
pub mod proc;
pub mod stack;

// Re-export channel types from channel module
pub use channel::{
    alt, chan, chanclose, chancreate, chaninit, chanisclosed, nbrecv, nbrecvul, nbsend,
    nbsendul, recv, recvp, recvul, select, send, sendp, sendul, AltEntry, AltOpType, ChanState, Channel,
    ChannelError,
};

// Re-export rendezvous functions
pub use rendez::{
    _threadrendezvous, exchange, install_kernel_backend, KernelBackend, Rendez, RendezvousError,
};

// Re-export pipe
pub use pipe::{Pipe, pipe};

// Re-export thread functions
pub use thread::{
    Thread, ThreadId, ThreadState, ThreadManager,
    thread_id, thread_name, thread_yield, thread_create, thread_exit, thread_sleep_ms,
    init_threads,
    DEFAULT_STACK_SIZE,
};

// Re-export note functions
pub use note::{
    Note, NotePriority, NoteHandler, NoteMode, ThreadNotes,
    thread_post_note, thread_kill, thread_interrupt, thread_raise,
    note_names,
};

// Re-export scheduler and context primitives
pub use context::ThreadContext;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
pub use context::{thread_context_save, thread_context_restore};
pub use sched_impl::{sched_enter, sched_yield, sched_sleep, sched_wake};
pub use proc::ThreadProc;
pub use stack::ThreadStack;
