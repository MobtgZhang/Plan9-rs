#![no_std]
#![no_main]

extern crate alloc;

use alloc::{collections::VecDeque, format, vec::Vec};
use cmd::{arg, network, syscall};
use core::ptr;
use linked_list_allocator::LockedHeap;

const USAGE: &str = "usage: aan [-cr] [-m seconds] address|listener";
const PAYLOAD: usize = 8192;
const HEADER: usize = 12;
const EVENT: usize = 8;
const WINDOW: usize = 10;
const HEARTBEAT: u32 = u32::MAX;
const HEARTBEAT_MS: u64 = 8_000;
const FIRST_TIMEOUT_MS: u64 = 60_000;
const HEAP_SIZE: usize = 192 * 1024;

type Result<T> = core::result::Result<T, &'static str>;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe { ALLOCATOR.lock().init(ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE) };
    match options(argc as usize, argv as *const *const u8)
        .and_then(|(endpoint, timeout, reliable_close)| run(endpoint, timeout, reliable_close))
    {
        Ok(()) => syscall::exit(0),
        Err(error) => {
            syscall::write_all(2, format!("aan: {error}\n").as_bytes());
            syscall::exits(error);
        }
    }
}

enum Endpoint<'a> {
    Dial(&'a str),
    Listen(&'a str),
}

fn options(argc: usize, argv: *const *const u8) -> Result<(Endpoint<'static>, u64, bool)> {
    let mut client = false;
    let mut reliable_close = false;
    let mut timeout = 86_400;
    let mut index = 1;
    while let Some(option) = arg(argc, argv, index) {
        index += 1;
        match option {
            "-c" => client = true,
            "-r" => reliable_close = true,
            "-m" => {
                timeout = arg(argc, argv, index)
                    .and_then(|value| value.parse::<u32>().ok())
                    .filter(|value| *value != 0)
                    .ok_or(USAGE)?;
                index += 1;
            }
            address if index == argc && !address.starts_with('-') => {
                let endpoint = if client {
                    Endpoint::Dial(address)
                } else {
                    Endpoint::Listen(address.trim_end_matches("/local"))
                };
                return Ok((endpoint, u64::from(timeout) * 1000, reliable_close));
            }
            _ => return Err(USAGE),
        }
    }
    Err(USAGE)
}

struct File(i64);

impl File {
    fn open(path: &str, mode: u32) -> Result<Self> {
        let name = syscall::make_cstr(path);
        if path.len() >= name.len() {
            return Err("network path too long");
        }
        let fd = syscall::open(name.as_ptr(), mode | syscall::OCEXEC);
        if fd < 0 {
            return Err("cannot open network file");
        }
        Ok(Self(fd))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        syscall::close(self.0);
    }
}

fn pipe() -> Result<[File; 2]> {
    let mut ends = [-1; 2];
    if syscall::pipe(&mut ends) < 0 {
        return Err("cannot create aan pipe");
    }
    Ok(ends.map(File))
}

fn accept(listener: &str) -> Result<File> {
    let (network, id) = listener.rsplit_once('/').ok_or(USAGE)?;
    let _: u32 = id.parse().map_err(|_| USAGE)?;
    let accepted = File::open(&format!("{listener}/listen"), syscall::OREAD)?;
    let mut buffer = [0; 16];
    let count = syscall::read(accepted.0, buffer.as_mut_ptr(), buffer.len());
    let id: u32 = core::str::from_utf8(&buffer[..usize::try_from(count).map_err(|_| "accept interrupted")?])
        .map_err(|_| "invalid TCP conversation")?.trim().parse().map_err(|_| "invalid TCP conversation")?;
    File::open(&format!("{network}/{id}/data"), syscall::ORDWR)
}

impl Endpoint<'_> {
    fn reconnect(&self, timeout: u64) -> Result<File> {
        let start = now_ms();
        loop {
            let remaining = timeout.saturating_sub(now_ms().saturating_sub(start));
            if remaining == 0 {
                return Err("connection timed out");
            }
            let result = match self {
                Self::Dial(address) => {
                    syscall::alarm(remaining.min(5_000));
                    network::open_tcp(address, false).map(File)
                }
                Self::Listen(listener) => {
                    syscall::alarm(remaining);
                    accept(listener)
                }
            };
            syscall::alarm(0);
            if matches!(self, Self::Listen(_)) || result.is_ok() {
                return result;
            }
            syscall::sleep_ms(remaining.min(1_000));
        }
    }
}

struct Worker(i64);

impl Worker {
    fn spawn(work: impl FnOnce()) -> Result<Self> {
        let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG);
        if pid < 0 {
            return Err("cannot fork aan worker");
        }
        if pid == 0 {
            work();
            syscall::exit(0);
        }
        Ok(Self(pid))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let path = format!("/proc/{}/ctl", self.0);
        if let Ok(ctl) = File::open(&path, syscall::OWRITE) {
            syscall::write(ctl.0, b"kill".as_ptr(), 4);
        }
        while syscall::wait(self.0 as i32) == syscall::EINTR {}
    }
}

fn run(endpoint: Endpoint<'_>, timeout: u64, reliable_close: bool) -> Result<()> {
    syscall::notify(Some(note));
    let [events, sender] = pipe()?;
    let [credits, tokens] = pipe()?;
    write_all(tokens.0, &[0; WINDOW])?;
    let _input = Worker::spawn(|| {
        syscall::close(events.0);
        syscall::close(tokens.0);
        syscall::close(1);
        let mut event = [0; EVENT + PAYLOAD];
        while read_exact(credits.0, &mut [0]).is_ok() {
            let count = loop {
                let count = syscall::read(0, event[EVENT..].as_mut_ptr(), PAYLOAD);
                if count != syscall::EINTR {
                    break count;
                }
            };
            let length = count.max(0) as usize;
            if send_event(sender.0, 0, &mut event[..EVENT + length]).is_err() || length == 0 {
                break;
            }
        }
    })?;
    syscall::close(0);

    let mut session = Session::default();
    let mut close_deadline = None;
    let mut generation = 0u32;
    let mut event = [0; EVENT + HEADER + PAYLOAD];
    loop {
        let reconnect_timeout = if generation == 0 { FIRST_TIMEOUT_MS } else { timeout };
        let socket = endpoint.reconnect(reconnect_timeout.min(close_remaining(close_deadline)?))?;
        generation = generation.checked_add(1).ok_or("too many reconnections")?;
        let reader = Worker::spawn(|| {
            syscall::close(events.0);
            syscall::close(credits.0);
            syscall::close(tokens.0);
            syscall::close(1);
            receive(socket.0, sender.0, generation);
        })?;
        let mut alive = true;
        for frame in &session.pending {
            alive = send(socket.0, frame, session.incoming).is_ok();
            if !alive {
                break;
            }
            if !reliable_close && frame.len() == HEADER {
                return Ok(());
            }
        }
        let mut last_received = now_ms();
        let mut next_heartbeat = last_received + HEARTBEAT_MS;
        while alive {
            let now = now_ms();
            let remaining = close_remaining(close_deadline)?;
            if now.saturating_sub(last_received) >= 3 * HEARTBEAT_MS {
                break;
            }
            if now >= next_heartbeat {
                if acknowledge(socket.0, session.incoming).is_err() {
                    break;
                }
                next_heartbeat = now + HEARTBEAT_MS;
            }
            let wait = next_heartbeat.saturating_sub(now).max(1).min(remaining);
            syscall::alarm(wait);
            let count = syscall::read(events.0, event.as_mut_ptr(), 1);
            syscall::alarm(0);
            if count == syscall::EINTR {
                continue;
            }
            if count != 1 {
                return Err("aan event pipe closed");
            }
            read_exact(events.0, &mut event[1..EVENT])?;
            let source = word(&event, 0);
            let length = word(&event, 4) as usize;
            let data = event.get_mut(EVENT..EVENT + length).ok_or("invalid aan event")?;
            read_exact(events.0, data)?;
            if source == 0 {
                let ack = session.incoming;
                let frame = session.queue(data)?;
                alive = send(socket.0, frame, ack).is_ok();
                if length == 0 {
                    if reliable_close {
                        close_deadline = Some(now_ms() + timeout + 3 * HEARTBEAT_MS);
                    } else if alive {
                        return Ok(());
                    }
                }
            } else if source == generation {
                if length == 0 {
                    break;
                }
                last_received = now_ms();
                let previous = session.incoming;
                if session.receive(data, tokens.0)? {
                    if !reliable_close {
                        return Ok(());
                    }
                    if syscall::pipe_shutdown_write(1) < 0 {
                        return Err("cannot close aan output");
                    }
                }
                let sequence = word(data, 4);
                if session.incoming != previous || reliable_close && sequence < session.incoming {
                    alive = acknowledge(socket.0, session.incoming).is_ok();
                    next_heartbeat = now_ms() + HEARTBEAT_MS;
                }
            }
            if alive && session.peer_closed && close_deadline.is_some() && session.pending.is_empty() {
                return Ok(());
            }
        }
        drop(reader);
    }
}

fn now_ms() -> u64 {
    syscall::time(1).max(0) as u64
}

fn close_remaining(deadline: Option<u64>) -> Result<u64> {
    match deadline {
        Some(deadline) => deadline.checked_sub(now_ms()).filter(|remaining| *remaining != 0)
            .ok_or("aan close timed out"),
        None => Ok(u64::MAX),
    }
}

#[derive(Default)]
struct Session {
    pending: VecDeque<Vec<u8>>,
    outgoing: u32,
    incoming: u32,
    acknowledged: u32,
    peer_closed: bool,
}

impl Session {
    fn queue(&mut self, data: &[u8]) -> Result<&[u8]> {
        if self.pending.len() == WINDOW || self.outgoing == HEARTBEAT {
            return Err("aan transmission window exhausted");
        }
        let mut frame = Vec::with_capacity(HEADER + data.len());
        frame.extend_from_slice(&(data.len() as u32).to_le_bytes());
        frame.extend_from_slice(&self.outgoing.to_le_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.extend_from_slice(data);
        self.pending.push_back(frame);
        self.outgoing += 1;
        Ok(self.pending.back().unwrap())
    }

    fn receive(&mut self, frame: &[u8], tokens: i64) -> Result<bool> {
        let sequence = word(frame, 4);
        let ack = word(frame, 8);
        if ack > self.outgoing {
            return Err("invalid aan acknowledgment");
        }
        if ack > self.acknowledged {
            let count = (ack - self.acknowledged) as usize;
            self.pending.drain(..count);
            self.acknowledged = ack;
            write_all(tokens, &[0; WINDOW][..count])?;
        }
        if sequence == HEARTBEAT {
            if frame.len() != HEADER {
                return Err("invalid aan heartbeat");
            }
            return Ok(false);
        }
        if sequence < self.incoming {
            return Ok(false);
        }
        if sequence > self.incoming {
            return Err("out of order aan frame");
        }
        if self.peer_closed {
            return Err("data after aan close");
        }
        if frame.len() == HEADER {
            self.incoming += 1;
            self.peer_closed = true;
            return Ok(true);
        }
        write_all(1, &frame[HEADER..])?;
        self.incoming += 1;
        Ok(false)
    }
}

fn receive(socket: i64, sender: i64, generation: u32) {
    let mut event = [0; EVENT + HEADER + PAYLOAD];
    loop {
        if read_exact(socket, &mut event[EVENT..EVENT + HEADER]).is_err() {
            break;
        }
        let length = word(&event, EVENT) as usize;
        if length > PAYLOAD {
            break;
        }
        let end = EVENT + HEADER + length;
        if read_exact(socket, &mut event[EVENT + HEADER..end]).is_err() {
            break;
        }
        if send_event(sender, generation, &mut event[..end]).is_err() {
            return;
        }
    }
    let _ = send_event(sender, generation, &mut event[..EVENT]);
}

fn send_event(fd: i64, source: u32, event: &mut [u8]) -> Result<()> {
    let length = (event.len() - EVENT) as u32;
    event[..4].copy_from_slice(&source.to_le_bytes());
    event[4..8].copy_from_slice(&length.to_le_bytes());
    let count = syscall::write(fd, event.as_ptr(), event.len());
    if count != event.len() as i64 {
        return Err("cannot send aan event");
    }
    Ok(())
}

fn send(socket: i64, frame: &[u8], ack: u32) -> Result<()> {
    let mut header: [u8; HEADER] = frame[..HEADER].try_into().unwrap();
    header[8..].copy_from_slice(&ack.to_le_bytes());
    syscall::alarm(HEARTBEAT_MS);
    let result = write_all(socket, &header).and_then(|()| write_all(socket, &frame[HEADER..]));
    syscall::alarm(0);
    result
}

fn acknowledge(socket: i64, incoming: u32) -> Result<()> {
    let mut heartbeat = [0; HEADER];
    heartbeat[4..8].copy_from_slice(&HEARTBEAT.to_le_bytes());
    send(socket, &heartbeat, incoming)
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_exact(fd: i64, mut buffer: &mut [u8]) -> Result<()> {
    while !buffer.is_empty() {
        match syscall::read(fd, buffer.as_mut_ptr(), buffer.len()) {
            syscall::EINTR => continue,
            count if count > 0 => buffer = &mut buffer[count as usize..],
            _ => return Err("cannot read aan stream"),
        }
    }
    Ok(())
}

fn write_all(fd: i64, mut buffer: &[u8]) -> Result<()> {
    while !buffer.is_empty() {
        let count = syscall::write(fd, buffer.as_ptr(), buffer.len());
        if count <= 0 {
            return Err("cannot write aan stream");
        }
        buffer = &buffer[count as usize..];
    }
    Ok(())
}

extern "C" fn note(_registers: *mut u8, message: *const u8) {
    for known in [b"alarm\0".as_slice(), b"sys: write on closed pipe\0"] {
        if (0..known.len()).all(|index| unsafe { message.add(index).read() } == known[index]) {
            syscall::noted(0);
            return;
        }
    }
    syscall::noted(1);
}
