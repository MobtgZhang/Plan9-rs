//! Exercises the kernel's 9P request, reply, cancellation and budget state
//! through a deterministic pipe and clock. The wire parser is fuzzed separately.
#![no_main]

extern crate alloc;

use libfuzzer_sys::fuzz_target;

mod dev {
    #[derive(Clone, Copy, Debug)]
    pub enum Error {
        Eagain,
        Eintr,
        Einval,
        Eio,
        Enomem,
    }
}

mod proc {
    pub enum Error {
        Eagain,
        Closed,
    }

    pub type Result<T> = core::result::Result<T, Error>;

    pub trait Chan {
        fn read(&mut self, data: &mut [u8]) -> Result<usize>;
        fn write(&mut self, data: &[u8]) -> Result<usize>;
    }
}

mod netstack {
    use crate::dev::Error;
    use core::sync::atomic::{AtomicU64, Ordering};

    pub const IO_TIMEOUT: u64 = 5_000;
    pub static CLOCK: AtomicU64 = AtomicU64::new(0);

    pub fn now() -> u64 {
        CLOCK.load(Ordering::Relaxed)
    }

    pub enum Protocol {
        Tcp,
    }

    pub struct Network;
    impl Network {
        pub fn read(&mut self, _: Protocol, _: u32, _: &mut [u8]) -> Result<Option<usize>, Error> {
            unreachable!("this harness uses the pipe transport")
        }
        pub fn write(&mut self, _: Protocol, _: u32, _: &[u8]) -> Result<Option<usize>, Error> {
            unreachable!("this harness uses the pipe transport")
        }
    }

    pub fn with_network<T>(op: impl FnOnce(&mut Network) -> Result<T, Error>) -> Result<T, Error> {
        op(&mut Network)
    }
}

mod devmnt {
    use super::{dev::Error, netstack, proc};
    use core::sync::atomic::Ordering;
    use std::collections::VecDeque;

    type Transport = dyn proc::Chan;

    mod budget {
        include!("../../crates/kernel/src/devmnt/budget.rs");
    }
    #[allow(dead_code)]
    mod wire {
        include!("../../crates/kernel/src/devmnt/wire.rs");
    }
    use wire::*;
    mod mux {
        include!("../../crates/kernel/src/devmnt/mux.rs");
    }

    fn reply_result(kind: u8, reply_type: u8, reply: Vec<u8>) -> Result<Vec<u8>, Error> {
        if reply_type == kind + 1 {
            Ok(reply)
        } else {
            Err(Error::Eio)
        }
    }

    #[derive(Default)]
    struct Pipe {
        incoming: VecDeque<u8>,
        outgoing: Vec<u8>,
        fragment: usize,
        closed: bool,
    }

    impl Pipe {
        fn reply(&mut self, index: usize, error: bool, payload: &[u8]) {
            let mut frames = self.outgoing.as_slice();
            for frame_index in 0..=index {
                let Some(header) = frames.get(..7) else { break };
                let size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
                assert!((7..=MSIZE as usize).contains(&size));
                let Some((frame, rest)) = frames.split_at_checked(size) else { break };
                frames = rest;
                if frame_index == index {
                    let body = if frame[4] == TFLUSH { &[] } else { payload };
                    self.incoming.extend(((body.len() + 7) as u32).to_le_bytes());
                    self.incoming.push_back(if error { RERROR } else { frame[4] + 1 });
                    self.incoming.extend(frame[5..7].iter().copied());
                    self.incoming.extend(body.iter().copied());
                }
            }
        }
    }

    impl proc::Chan for Pipe {
        fn read(&mut self, data: &mut [u8]) -> proc::Result<usize> {
            let count = data.len().min(self.incoming.len()).min(self.fragment);
            if count == 0 && !self.closed {
                return Err(proc::Error::Eagain);
            }
            for (out, byte) in data.iter_mut().zip(self.incoming.drain(..count)) {
                *out = byte;
            }
            Ok(count)
        }

        fn write(&mut self, data: &[u8]) -> proc::Result<usize> {
            if self.closed {
                return Err(proc::Error::Closed);
            }
            if self.fragment == 0 {
                return Err(proc::Error::Eagain);
            }
            let count = data.len().min(self.fragment);
            self.outgoing.extend_from_slice(&data[..count]);
            Ok(count)
        }
    }

    pub fn run(input: &[u8]) {
        let mut mux = mux::Mux::default();
        let mut pipe = Pipe::default();
        let mut tags = [NOTAG; 16];

        netstack::CLOCK.store(0, Ordering::Relaxed);
        mux.start(1000, b"version offer").unwrap();
        for operation in input.chunks_exact(8).take(1024) {
            let [opcode, select, arg, fragment, payload @ ..] = operation else { unreachable!() };
            let index = usize::from(*select) % tags.len();
            let tag = &mut tags[index];
            pipe.fragment = usize::from(*fragment);
            match opcode % 11 {
                0 => {
                    let kind = [TREAD, TWRITE, TREMOVE][usize::from(*arg) % 3];
                    if let Ok(new_tag) = mux.submit(kind, payload, MSIZE) {
                        *tag = new_tag;
                    }
                }
                1 => mux.abandon(*tag),
                2 => mux.interrupt(*tag),
                3 => mux.abandon_and_clunk(*tag, u32::from(*arg), MSIZE),
                4 => {
                    let _ = mux.take(*tag);
                }
                5 | 6 => pipe.reply(usize::from(*select), opcode % 11 == 6, payload),
                7 => pipe.incoming.extend(payload.iter().copied()),
                8 => {
                    netstack::CLOCK.fetch_add(u64::from(*arg) * 100, Ordering::Relaxed);
                }
                9 => pipe.closed = true,
                _ => mux.detach(*tag),
            }
            mux.poll(mux::Stream::Pipe(&mut pipe), MSIZE);
        }
        drop(mux);

        // All charges held by completed, pending and abandoned requests
        // must be reusable after the session closes.
        let mut fresh = mux::Mux::default();
        fresh.start(1000, b"version offer").unwrap();
        for _ in 1..64 {
            fresh.submit(TREAD, &[], MSIZE).unwrap();
        }
        assert!(!fresh.has_background());
    }
}

fuzz_target!(|input: &[u8]| devmnt::run(input));
