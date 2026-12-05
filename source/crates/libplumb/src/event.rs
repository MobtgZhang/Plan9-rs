//! Plumb Event Handling — `eplumb`
//!
//! Implements the user-facing event loop helpers from
//! `sys/src/libplumb/eplumb.c`:
//!
//! - [`eplumb`] — wait for a plumb event on a file descriptor and
//!   return a [`Plumbmsg`].
//! - [`PlumbEventLoop`] — a higher-level wrapper that drives the
//!   event loop until [`PlumbEventLoop::quit`] is called.
//!
//! Reference: `sys/src/libplumb/eplumb.c`.

use crate::error::PlumbError;
use crate::message::Plumbmsg;
use crate::port::{Port, RecvBuffer};

/// Result of an [`eplumb`] call.
pub type PlumbEventResult = Result<Plumbmsg, PlumbError>;

/// Receive the next framed message using the supplied receive buffer.
/// A deadline is an absolute millisecond value on the port transport's clock.
pub fn eplumb(port: &mut Port, buf: &mut RecvBuffer, deadline: Option<u64>) -> PlumbEventResult {
    port.recv_buffered(buf, deadline)
}

/// Higher-level event loop helper.
///
/// The loop calls a user-supplied closure for each message until the
/// closure returns [`PlumbLoopControl::Quit`] or an error occurs.
///
/// # Example
/// ```ignore
/// let mut port = Port::open("/mnt/plumb/send")?;
/// port.connect(transport);
/// let mut eloop = PlumbEventLoop::new(port, RecvBuffer::default());
/// eloop.run(|msg| {
///     // do something with msg
///     PlumbLoopControl::Continue
/// })?;
/// ```
pub struct PlumbEventLoop {
    port: Port,
    buf: RecvBuffer,
    /// Set to true by [`PlumbEventLoop::quit`].
    quit: bool,
}

impl PlumbEventLoop {
    /// Construct a new event loop.
    pub fn new(port: Port, buf: RecvBuffer) -> Self {
        Self {
            port,
            buf,
            quit: false,
        }
    }

    /// Borrow the inner port.
    pub fn port(&mut self) -> &mut Port {
        &mut self.port
    }

    /// Borrow the inner receive buffer.
    pub fn buffer(&mut self) -> &mut RecvBuffer {
        &mut self.buf
    }

    /// True if the loop has been asked to quit.
    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Request that the loop exit at the next iteration.
    pub fn quit(&mut self) {
        self.quit = true;
    }

    /// Drive the loop until the closure returns [`PlumbLoopControl::Quit`]
    /// or an error occurs.
    pub fn run<F>(&mut self, mut handler: F) -> Result<usize, PlumbError>
    where
        F: FnMut(&Plumbmsg) -> PlumbLoopControl,
    {
        let mut seen = 0usize;
        loop {
            if self.quit {
                break;
            }
            match eplumb(&mut self.port, &mut self.buf, None) {
                Ok(msg) => {
                    seen += 1;
                    match handler(&msg) {
                        PlumbLoopControl::Continue => continue,
                        PlumbLoopControl::Quit => self.quit(),
                    }
                }
                Err(PlumbError::WouldBlock) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(seen)
    }
}

/// Control flow returned by the event loop handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlumbLoopControl {
    /// Continue processing messages.
    Continue,
    /// Stop the loop after the current message.
    Quit,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loop_control_eq() {
        assert_eq!(PlumbLoopControl::Continue, PlumbLoopControl::Continue);
        assert_ne!(PlumbLoopControl::Continue, PlumbLoopControl::Quit);
    }

    #[test]
    fn test_event_loop_quit() {
        // The loop should exit cleanly even with no real port (we use
        // a dummy path; recv will return WouldBlock).
        let port = Port::open("/mnt/plumb/none").expect("port open should succeed");
        let buf = RecvBuffer::default();
        let mut eloop = PlumbEventLoop::new(port, buf);
        assert!(!eloop.should_quit());
        eloop.quit();
        assert!(eloop.should_quit());
        let seen = eloop
            .run(|_| PlumbLoopControl::Continue)
            .expect("run should not error");
        assert_eq!(seen, 0);
    }

    #[test]
    fn test_event_loop_quit_from_handler() {
        let message = Plumbmsg::new_text("test", "edit", "hello");
        let port = Port::open("/mnt/plumb/none").expect("port open should succeed");
        let mut buf = RecvBuffer::default();
        buf.push(&crate::plumbpack(&message).unwrap());
        buf.push(&crate::plumbpack(&message).unwrap());
        let mut eloop = PlumbEventLoop::new(port, buf);
        let seen = eloop
            .run(|received| {
                assert_eq!(received.data_as_str(), Some("hello"));
                PlumbLoopControl::Quit
            })
            .expect("run should not error");
        assert_eq!(seen, 1);
        assert!(eloop.should_quit());
        assert!(eloop.buffer().has_message());
    }

    #[test]
    fn test_event_loop_quit_then_handler() {
        let port = Port::open("/mnt/plumb/none").expect("port open should succeed");
        let buf = RecvBuffer::default();
        let mut eloop = PlumbEventLoop::new(port, buf);
        // Pre-set quit so the loop exits before calling the handler.
        eloop.quit();
        let mut calls = 0;
        let seen = eloop
            .run(|_| {
                calls += 1;
                PlumbLoopControl::Continue
            })
            .expect("run should not error");
        assert_eq!(seen, 0);
        assert_eq!(calls, 0);
    }
}
