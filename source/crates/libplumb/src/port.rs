//! Streaming plumb messages over an open port.

use alloc::{boxed::Box, string::String, vec::Vec};

use crate::error::PlumbError;
use crate::message::Plumbmsg;
use crate::pack::{get_data_offset, get_expected_size, plumbpack};
use crate::unpack::plumbunpackpartial;

pub const PLUMB_MOUNT_POINT: &str = "/mnt/plumb/send";
pub const MAX_MESSAGE_SIZE: usize = 8192;

/// Transport for an opened plumb file or an equivalent stream.
pub trait PortIo {
    /// Read some bytes. An empty read is end of file. A deadline uses the same
    /// monotonic clock as `now_ms`, and the current time requests a poll.
    fn read(&mut self, output: &mut [u8], deadline: Option<u64>) -> Result<usize, PlumbError>;

    /// Write one whole message in a single operation.
    fn write(&self, message: &[u8]) -> Result<usize, PlumbError>;

    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct RecvBuffer {
    data: Vec<u8>,
    pos: usize,
}

impl RecvBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8]) {
        if self.pos != 0
            && (self.pos >= self.len() || self.data.capacity() - self.data.len() < data.len())
        {
            self.data.copy_within(self.pos.., 0);
            self.data.truncate(self.len());
            self.pos = 0;
        }
        self.data.extend_from_slice(data);
    }

    fn frame_size(&self) -> Result<Option<usize>, PlumbError> {
        let input = &self.data[self.pos..];
        let Some(header) = get_data_offset(input) else {
            return if input.len() >= MAX_MESSAGE_SIZE {
                Err(PlumbError::UnpackError)
            } else {
                Ok(None)
            };
        };
        let size = get_expected_size(input)
            .and_then(|length| header.checked_add(length))
            .filter(|length| *length <= MAX_MESSAGE_SIZE)
            .ok_or(PlumbError::UnpackError)?;
        Ok((input.len() >= size).then_some(size))
    }

    pub fn has_message(&self) -> bool {
        matches!(self.frame_size(), Ok(Some(_)))
    }

    pub fn try_message(&mut self) -> Result<Option<Plumbmsg>, PlumbError> {
        if self.frame_size()?.is_none() {
            return Ok(None);
        }
        self.get_message().map(Some)
    }

    pub fn get_message(&mut self) -> Result<Plumbmsg, PlumbError> {
        let size = self.frame_size()?.ok_or(PlumbError::UnpackError)?;
        let (message, consumed) = plumbunpackpartial(&self.data[self.pos..self.pos + size], false)?;
        self.pos += consumed;
        if self.is_empty() {
            self.clear();
        }
        Ok(message)
    }

    pub fn len(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self) {
        self.data.clear();
        self.pos = 0;
    }

    fn receive(
        &mut self,
        io: &mut dyn PortIo,
        deadline: Option<u64>,
    ) -> Result<Plumbmsg, PlumbError> {
        let mut chunk = [0; 1024];
        loop {
            if self.frame_size()?.is_some() {
                return self.get_message();
            }
            let count = io.read(&mut chunk, deadline)?;
            if count == 0 {
                return Err(if self.is_empty() {
                    PlumbError::NotConnected
                } else {
                    PlumbError::UnpackError
                });
            }
            self.push(chunk.get(..count).ok_or(PlumbError::IoError)?);
        }
    }
}

pub struct Port {
    name: String,
    io: Option<Box<dyn PortIo>>,
    recv_buf: RecvBuffer,
}

impl core::fmt::Debug for Port {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Port")
            .field("name", &self.name)
            .field("connected", &self.is_connected())
            .field("recv_buf", &self.recv_buf)
            .finish()
    }
}

impl Port {
    #[cfg(feature = "std")]
    pub fn open_file(path: &str, write: bool) -> Result<Self, PlumbError> {
        let file = std::fs::OpenOptions::new().read(!write).write(write).open(path).map_err(file_error)?;
        let mut port = Self::open_path(path)?;
        port.connect(FilePort { file, start: std::time::Instant::now() });
        Ok(port)
    }

    /// Create a port for a path. Install the opened transport with `connect`.
    pub fn open(name: &str) -> Result<Self, PlumbError> {
        Self::open_path(if name.is_empty() {
            PLUMB_MOUNT_POINT
        } else {
            name
        })
    }

    pub fn open_path(path: &str) -> Result<Self, PlumbError> {
        Ok(Self {
            name: path.into(),
            io: None,
            recv_buf: RecvBuffer::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_connected(&self) -> bool {
        self.io.is_some()
    }

    pub fn connect(&mut self, io: impl PortIo + 'static) {
        self.recv_buf.clear();
        self.io = Some(Box::new(io));
    }

    pub fn disconnect(&mut self) {
        self.io = None;
        self.recv_buf.clear();
    }

    pub fn close(&mut self) {
        self.disconnect();
    }

    pub fn send(&self, msg: &Plumbmsg) -> Result<(), PlumbError> {
        let io = self.io.as_deref().ok_or(PlumbError::NotConnected)?;
        let data = plumbpack(msg)?;
        if data.len() > MAX_MESSAGE_SIZE {
            return Err(PlumbError::PackError);
        }
        if io.write(&data)? != data.len() {
            return Err(PlumbError::IoError);
        }
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Plumbmsg, PlumbError> {
        self.receive(None)
    }

    pub fn recv_timeout(&mut self, timeout_ms: u32) -> Result<Plumbmsg, PlumbError> {
        let start = self.io.as_deref().ok_or(PlumbError::NotConnected)?.now_ms();
        self.receive(Some(start.saturating_add(u64::from(timeout_ms))))
    }

    pub(crate) fn recv_buffered(
        &mut self,
        buffer: &mut RecvBuffer,
        deadline: Option<u64>,
    ) -> Result<Plumbmsg, PlumbError> {
        if buffer.frame_size()?.is_some() {
            return buffer.get_message();
        }
        buffer.receive(
            self.io.as_deref_mut().ok_or(PlumbError::NotConnected)?,
            deadline,
        )
    }

    fn receive(&mut self, deadline: Option<u64>) -> Result<Plumbmsg, PlumbError> {
        self.recv_buf.receive(
            self.io.as_deref_mut().ok_or(PlumbError::NotConnected)?,
            deadline,
        )
    }

    pub fn send_and_recv(&mut self, msg: &Plumbmsg) -> Result<Plumbmsg, PlumbError> {
        self.send(msg)?;
        self.recv()
    }
}

#[cfg(feature = "std")]
struct FilePort {
    file: std::fs::File,
    start: std::time::Instant,
}

#[cfg(feature = "std")]
impl PortIo for FilePort {
    fn read(&mut self, output: &mut [u8], deadline: Option<u64>) -> Result<usize, PlumbError> {
        use std::io::Read;
        if deadline.is_some() {
            return Err(PlumbError::Unsupported);
        }
        self.file.read(output).map_err(file_error)
    }

    fn write(&self, message: &[u8]) -> Result<usize, PlumbError> {
        use std::io::Write;
        (&self.file).write(message).map_err(file_error)
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

#[cfg(feature = "std")]
fn file_error(error: std::io::Error) -> PlumbError {
    match error.kind() {
        std::io::ErrorKind::NotFound => PlumbError::PortNotFound,
        std::io::ErrorKind::PermissionDenied => PlumbError::PermissionDenied,
        std::io::ErrorKind::WouldBlock => PlumbError::WouldBlock,
        _ => PlumbError::IoError,
    }
}

impl Default for Port {
    fn default() -> Self {
        Self::open(PLUMB_MOUNT_POINT).expect("default plumb path")
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, rc::Rc};
    use core::cell::RefCell;

    use super::*;

    struct MemoryPort {
        reads: VecDeque<Result<Vec<u8>, PlumbError>>,
        writes: Rc<RefCell<Vec<u8>>>,
    }

    impl PortIo for MemoryPort {
        fn read(&mut self, output: &mut [u8], deadline: Option<u64>) -> Result<usize, PlumbError> {
            assert_eq!(deadline, Some(110));
            let chunk = self.reads.pop_front().ok_or(PlumbError::Timeout)??;
            output[..chunk.len()].copy_from_slice(&chunk);
            Ok(chunk.len())
        }

        fn write(&self, data: &[u8]) -> Result<usize, PlumbError> {
            self.writes.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }

        fn now_ms(&self) -> u64 {
            100
        }
    }

    #[test]
    fn port_preserves_partial_and_concatenated_frames() {
        let mut first = Plumbmsg::new_text("app", "edit", "file");
        first.add_attr("file", "试 '文'");
        let mut second = Plumbmsg::new("app", "edit", "binary");
        second.set_data(b"\0\n");
        let first_frame = plumbpack(&first).unwrap();
        let second_frame = plumbpack(&second).unwrap();
        let writes = Rc::new(RefCell::new(Vec::new()));
        let mut port = Port::default();
        assert_eq!(port.send(&first), Err(PlumbError::NotConnected));
        port.connect(MemoryPort {
            reads: [
                Ok(first_frame[..7].to_vec()),
                Err(PlumbError::Timeout),
                Ok([&first_frame[7..], &second_frame].concat()),
            ]
            .into(),
            writes: writes.clone(),
        });
        port.send(&first).unwrap();
        assert_eq!(*writes.borrow(), first_frame);
        assert_eq!(port.recv_timeout(10).unwrap_err(), PlumbError::Timeout);
        assert_eq!(
            port.recv_timeout(10).unwrap().get_attr("file"),
            Some("试 '文'")
        );
        assert_eq!(port.recv_timeout(10).unwrap().data, second.data);
    }

    #[test]
    fn oversized_frame_and_inconsistent_length_fail() {
        let mut buffer = RecvBuffer::new();
        let header = alloc::format!("src\ndst\n\ntext\n\n{}\n", usize::MAX);
        buffer.push(header.as_bytes());
        assert_eq!(buffer.get_message().unwrap_err(), PlumbError::UnpackError);
        assert_eq!(crate::plumbneedmore(header.as_bytes()), None);
        let mut message = Plumbmsg::new_text("src", "dst", "file");
        message.ndata = 0;
        assert_eq!(plumbpack(&message), Err(PlumbError::PackError));
    }
}
