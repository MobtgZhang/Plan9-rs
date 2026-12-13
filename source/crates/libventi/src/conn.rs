//! Venti session negotiation and RPC framing.

use alloc::{boxed::Box, string::String, vec, vec::Vec};

use crate::fcall::{MAXDATA, MAX_FRAME, MAX_STRING};
use crate::{MsgType, Score, VentiError, VentiResult, VtFcall};

pub const VENTI_VERSION: &str = "04";
pub const MAX_TAGS: usize = 256;

/// A connected byte stream. A transport must transfer the entire buffer or
/// return an error, including when it encounters EOF partway through a frame.
pub trait VentiTransport: Send {
    fn read_exact(&mut self, buffer: &mut [u8]) -> VentiResult<()>;
    fn write_all(&mut self, buffer: &[u8]) -> VentiResult<()>;
}

#[cfg(feature = "std")]
impl VentiTransport for std::net::TcpStream {
    fn read_exact(&mut self, buffer: &mut [u8]) -> VentiResult<()> {
        std::io::Read::read_exact(self, buffer).map_err(transport_error)
    }

    fn write_all(&mut self, buffer: &[u8]) -> VentiResult<()> {
        std::io::Write::write_all(self, buffer).map_err(transport_error)
    }
}

#[cfg(feature = "std")]
fn transport_error(error: std::io::Error) -> VentiError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => VentiError::Timeout,
        _ => VentiError::IoError,
    }
}

pub struct VentiConn {
    addr: String,
    session: Option<Session>,
    tags: [bool; MAX_TAGS],
    next_tag: u8,
}

struct Session {
    transport: Box<dyn VentiTransport>,
    version: &'static str,
    sid: String,
}

impl Session {
    fn handshake(mut transport: Box<dyn VentiTransport>) -> VentiResult<Self> {
        transport.write_all(b"venti-04:02-plan9-rs\n")?;
        let mut banner = Vec::new();
        loop {
            let mut byte = [0];
            transport.read_exact(&mut byte)?;
            match byte[0] {
                b'\n' => break,
                b' '..=b'~' if banner.len() < MAX_STRING => banner.push(byte[0]),
                _ => return Err(VentiError::protocol("invalid Venti banner")),
            }
        }
        let versions = banner
            .strip_prefix(b"venti-")
            .and_then(|suffix| {
                suffix
                    .iter()
                    .position(|byte| *byte == b'-')
                    .map(|separator| &suffix[..separator])
            })
            .ok_or_else(|| VentiError::protocol("invalid Venti banner"))?;
        let version = versions
            .split(|byte| *byte == b':')
            .find_map(|version| match version {
                b"04" => Some(VENTI_VERSION),
                b"02" => Some("02"),
                _ => None,
            })
            .ok_or_else(|| VentiError::protocol("no common Venti version"))?;
        let mut session = Self {
            transport,
            version,
            sid: String::new(),
        };
        session.send(&VtFcall::hello_client(version).pack()?)?;
        let response = check_response(session.receive()?, MsgType::Rhello, 0)?;
        session.sid = response.sid.ok_or(VentiError::InvalidMessage)?;
        Ok(session)
    }

    fn prefix_start(&self) -> usize {
        if self.version == "02" {
            2
        } else {
            0
        }
    }

    fn send(&mut self, frame: &[u8]) -> VentiResult<()> {
        let prefix = (frame.len() as u32).to_be_bytes();
        let start = self.prefix_start();
        self.transport.write_all(&prefix[start..])?;
        self.transport.write_all(frame)
    }

    fn receive(&mut self) -> VentiResult<VtFcall> {
        let mut prefix = [0; 4];
        let start = self.prefix_start();
        self.transport.read_exact(&mut prefix[start..])?;
        let size = u32::from_be_bytes(prefix) as usize;
        if !(2..=MAX_FRAME).contains(&size) {
            return Err(VentiError::protocol("invalid Venti frame length"));
        }
        let mut frame = vec![0; size];
        self.transport.read_exact(&mut frame)?;
        VtFcall::unpack(&frame).map(|(call, _)| call)
    }
}

fn check_response(response: VtFcall, expected: MsgType, tag: u8) -> VentiResult<VtFcall> {
    if response.tag != tag {
        return Err(VentiError::protocol("Venti reply tag mismatch"));
    }
    if response.msgtype == MsgType::Rerror {
        return Err(VentiError::server(
            response.error.ok_or(VentiError::InvalidMessage)?,
        ));
    }
    if response.msgtype != expected {
        return Err(VentiError::protocol("unexpected Venti reply"));
    }
    Ok(response)
}

impl VentiConn {
    pub fn new(addr: &str) -> Self {
        Self {
            addr: addr.into(),
            session: None,
            tags: [false; MAX_TAGS],
            next_tag: 1,
        }
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }
    pub fn is_connected(&self) -> bool {
        self.session.is_some()
    }
    pub fn sid(&self) -> Option<&str> {
        self.session.as_ref().map(|session| session.sid.as_str())
    }
    pub fn version(&self) -> &str {
        self.session
            .as_ref()
            .map_or(VENTI_VERSION, |session| session.version)
    }

    pub fn alloc_tag(&mut self) -> VentiResult<u8> {
        for _ in 1..MAX_TAGS {
            let tag = self.next_tag;
            self.next_tag = if tag == u8::MAX { 1 } else { tag + 1 };
            if !self.tags[usize::from(tag)] {
                self.tags[usize::from(tag)] = true;
                return Ok(tag);
            }
        }
        Err(VentiError::TagExhausted)
    }

    pub fn free_tag(&mut self, tag: u8) {
        self.tags[usize::from(tag)] = false;
    }
    pub fn tag_in_use(&self, tag: u8) -> bool {
        self.tags[usize::from(tag)]
    }
    pub fn peek_next_tag(&self) -> u8 {
        self.next_tag
    }

    fn disconnect(&mut self) {
        self.session = None;
        self.tags.fill(false);
        self.next_tag = 1;
    }

    /// Negotiate a new session over an already connected stream.
    pub fn connect_transport(
        &mut self,
        transport: impl VentiTransport + 'static,
    ) -> VentiResult<()> {
        self.close();
        self.session = Some(Session::handshake(Box::new(transport))?);
        Ok(())
    }

    /// Open a TCP connection to this client's address and perform the Venti handshake.
    #[cfg(feature = "std")]
    pub fn reconnect(&mut self) -> VentiResult<()> {
        use std::net::TcpStream;
        use std::time::Duration;

        self.close();
        let stream = if let Some(address) = self.addr.strip_prefix("tcp!") {
            let (host, port) = address
                .split_once('!')
                .filter(|(host, _)| !host.is_empty())
                .ok_or_else(|| VentiError::protocol("invalid Venti TCP address"))?;
            let port = port.parse::<u16>().map_err(|_| VentiError::protocol("invalid Venti TCP port"))?;
            TcpStream::connect((host, port)).map_err(transport_error)?
        } else {
            TcpStream::connect(self.addr.as_str()).map_err(transport_error)?
        };
        let timeout = Some(Duration::from_secs(30));
        stream.set_read_timeout(timeout).map_err(transport_error)?;
        stream.set_write_timeout(timeout).map_err(transport_error)?;
        self.connect_transport(stream)
    }

    /// Send the one-way goodbye message and release the transport.
    pub fn close(&mut self) {
        if self.is_connected() {
            let _ = self.send_fcall(&VtFcall::goodbye(0));
        }
        self.disconnect();
    }

    pub fn send_fcall(&mut self, call: &VtFcall) -> VentiResult<()> {
        let session = self.session.as_mut().ok_or(VentiError::NotConnected)?;
        if call.msgtype == MsgType::Tread
            && session.version == "02"
            && call.count.is_some_and(|count| count > u32::from(u16::MAX))
        {
            return Err(VentiError::InvalidMessage);
        }
        let result = session.send(&call.pack()?);
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    pub fn recv_fcall(&mut self) -> VentiResult<VtFcall> {
        let result = self
            .session
            .as_mut()
            .ok_or(VentiError::NotConnected)?
            .receive();
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn rpc(&mut self, mut call: VtFcall) -> VentiResult<VtFcall> {
        let expected = call.msgtype.response().ok_or(VentiError::InvalidMessage)?;
        call.tag = self.alloc_tag()?;
        let result = self
            .send_fcall(&call)
            .and_then(|()| self.recv_fcall())
            .and_then(|reply| check_response(reply, expected, call.tag));
        self.free_tag(call.tag);
        if matches!(&result, Err(VentiError::ProtocolError(_))) {
            self.disconnect();
        }
        result
    }

    pub fn read(&mut self, score: &Score, block_type: u32) -> VentiResult<Vec<u8>> {
        let reply = self.rpc(VtFcall::read_request(0, *score, block_type))?;
        let data = reply.data.ok_or(VentiError::InvalidMessage)?;
        if Score::from_data(&data) != *score {
            self.disconnect();
            return Err(VentiError::InvalidScore);
        }
        Ok(data)
    }

    pub fn write(&mut self, data: &[u8], block_type: u32) -> VentiResult<Score> {
        if data.len() > MAXDATA {
            return Err(VentiError::InvalidMessage);
        }
        let score = Score::from_data(data);
        let reply = self.rpc(VtFcall::write_request(0, score, block_type, data.to_vec()))?;
        if reply.score != Some(score) {
            self.disconnect();
            return Err(VentiError::InvalidScore);
        }
        Ok(score)
    }

    pub fn ping(&mut self) -> VentiResult<()> {
        self.rpc(VtFcall::ping(0)).map(|_| ())
    }
    pub fn sync(&mut self) -> VentiResult<()> {
        self.rpc(VtFcall::sync(0)).map(|_| ())
    }
}

impl Default for VentiConn {
    fn default() -> Self {
        Self::new("localhost:17034")
    }
}

impl core::fmt::Debug for VentiConn {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VentiConn")
            .field("addr", &self.addr)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl core::fmt::Display for VentiConn {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "VtConn({})", self.addr)
    }
}
