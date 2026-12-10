//! Pipe implementation (Plan 9 style)
//!
//! Implements pipes for inter-process communication.
//! Based on Plan 9's libthread/pipe.c

use alloc::sync::Arc;
use crate::Channel;

/// A bidirectional pipe
/// 
/// In Plan 9, pipes are unidirectional. This implementation provides
/// a simple buffered pipe that can be used for IPC.
pub struct Pipe {
    /// The channel for data
    channel: Channel<u8>,
}

impl Pipe {
    /// Create a new pipe with the given buffer size
    pub fn new(capacity: usize) -> Option<Self> {
        Some(Self {
            channel: Channel::with_capacity(capacity),
        })
    }
    
    /// Write data to the pipe
    /// Returns true if data was written
    pub fn write(&self, data: &[u8]) -> bool {
        for &byte in data {
            if self.channel.try_send(byte).is_err() {
                return false;
            }
        }
        true
    }
    
    /// Read data from the pipe
    /// Returns the number of bytes read
    pub fn read(&self, buf: &mut [u8]) -> usize {
        let mut count = 0;
        for byte in buf.iter_mut() {
            let Ok(value) = self.channel.try_recv() else {
                break;
            };
            *byte = value;
            count += 1;
        }
        count
    }
    
    /// Check if pipe is closed
    pub fn is_closed(&self) -> bool {
        self.channel.is_closed()
    }
    
    /// Close the pipe
    pub fn close(&self) {
        self.channel.close();
    }
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new(64).unwrap()
    }
}

/// Create a pipe pair (read end, write end)
/// 
/// Returns (read_pipe, write_pipe)
pub fn pipe() -> Option<(Arc<Pipe>, Arc<Pipe>)> {
    let pipe = Arc::new(Pipe::new(64)?);
    Some((Arc::clone(&pipe), pipe))
}
