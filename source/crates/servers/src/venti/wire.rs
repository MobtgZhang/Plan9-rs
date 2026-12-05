//! Plan 9 Venti wire protocol for the persistent Rust server.

use super::{block_score, BlockType, Score, VentiServer};
use alloc::{string::ToString, vec, vec::Vec};
use std::io::{self, Read, Write};
use std::sync::Mutex;

pub const MAX_BLOCK: usize = 56 * 1024;
const MAX_FRAME: usize = MAX_BLOCK + 6;
const MAX_STRING: usize = 1024;
const RERROR: u8 = 1;
const TPING: u8 = 2;
const THELLO: u8 = 4;
const TGOODBYE: u8 = 6;
const TREAD: u8 = 12;
const TWRITE: u8 = 14;
const TSYNC: u8 = 16;

#[derive(Clone, Copy)]
enum Version {
    V02,
    V04,
}

impl Version {
    fn name(self) -> &'static [u8] {
        match self {
            Self::V02 => b"02",
            Self::V04 => b"04",
        }
    }

    fn prefix_size(self) -> usize {
        match self {
            Self::V02 => 2,
            Self::V04 => 4,
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn negotiate(stream: &mut (impl Read + Write)) -> io::Result<Version> {
    stream.write_all(b"venti-04:02-plan9-rs\n")?;
    let mut line = Vec::new();
    while line.len() < MAX_STRING {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        match byte[0] {
            b'\n' => {
                let versions = line
                    .strip_prefix(b"venti-")
                    .ok_or_else(|| invalid("invalid Venti banner"))?;
                let versions = versions
                    .split(|&byte| byte == b'-')
                    .next()
                    .unwrap_or_default();
                return versions
                    .split(|&byte| byte == b':')
                    .find_map(|version| match version {
                        b"02" => Some(Version::V02),
                        b"04" => Some(Version::V04),
                        _ => None,
                    })
                    .ok_or_else(|| invalid("unsupported Venti version"));
            }
            b' '..=b'~' => line.push(byte[0]),
            _ => return Err(invalid("invalid Venti banner")),
        }
    }
    Err(invalid("Venti banner too long"))
}

fn read_frame(stream: &mut impl Read, version: Version) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 4];
    let start = prefix.len() - version.prefix_size();
    match stream.read_exact(&mut prefix[start..start + 1]) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    stream.read_exact(&mut prefix[start + 1..])?;
    let size = u32::from_be_bytes(prefix) as usize;
    if !(2..=MAX_FRAME).contains(&size) {
        return Err(invalid("invalid Venti frame length"));
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame)?;
    Ok(Some(frame))
}

fn write_frame(
    stream: &mut impl Write,
    version: Version,
    opcode: u8,
    tag: u8,
    body: &[u8],
) -> io::Result<()> {
    let length = ((body.len() + 2) as u32).to_be_bytes();
    let mut header = [0; 6];
    header[..4].copy_from_slice(&length);
    header[4..].copy_from_slice(&[opcode, tag]);
    stream.write_all(&header[4 - version.prefix_size()..])?;
    stream.write_all(body)
}

fn take_string<'a>(body: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (prefix, rest) = body.split_at_checked(2)?;
    let size = u16::from_be_bytes(prefix.try_into().ok()?) as usize;
    if size > MAX_STRING {
        return None;
    }
    let (value, rest) = rest.split_at_checked(size)?;
    *body = rest;
    Some(value)
}

fn valid_hello(mut body: &[u8], version: Version) -> Option<()> {
    if take_string(&mut body)? != version.name() {
        return None;
    }
    take_string(&mut body)?;
    let (&[_, crypto_count], rest) = body.split_first_chunk::<2>()?;
    let (&codec_count, codecs) = rest.get(usize::from(crypto_count)..)?.split_first()?;
    (usize::from(codec_count) == codecs.len()).then_some(())
}

pub(super) fn disk_type(kind: u8) -> Result<BlockType, &'static str> {
    Ok(match kind {
        1 => BlockType::Root,
        2 => BlockType::Directory,
        3 => BlockType::Pointer,
        4 => BlockType::Pointer1,
        5 => BlockType::Pointer2,
        6 => BlockType::Pointer3,
        7 => BlockType::Pointer4,
        8 => BlockType::Pointer5,
        9 => BlockType::Pointer6,
        13 => BlockType::Data,
        _ => return Err("invalid Venti block type"),
    })
}

fn read_parameters(
    body: &[u8],
    version: Version,
) -> Result<(Score, BlockType, usize), &'static str> {
    const BAD_READ: &str = "invalid Venti read request";
    let (&score, rest) = body.split_first_chunk::<20>().ok_or(BAD_READ)?;
    let (kind, count) = match rest {
        [kind, 0, high, low] => (*kind, u16::from_be_bytes([*high, *low]) as usize),
        [kind, 0, first, second, third, fourth] if matches!(version, Version::V04) => (
            *kind,
            u32::from_be_bytes([*first, *second, *third, *fourth]) as usize,
        ),
        _ => return Err(BAD_READ),
    };
    Ok((Score(score), disk_type(kind)?, count))
}

fn request(
    server: &Mutex<VentiServer>,
    version: Version,
    opcode: u8,
    body: &[u8],
    readonly: bool,
) -> Result<Vec<u8>, alloc::string::String> {
    let lock = || server.lock().map_err(|_| "Venti store unavailable");
    match opcode {
        TPING if body.is_empty() => Ok(Vec::new()),
        TREAD => {
            let (score, kind, count) = read_parameters(body, version)?;
            if score == block_score(&[]) {
                return Ok(Vec::new());
            }
            let data = lock()?
                .read_typed(&score, kind)
                .map_err(|error| error.to_string())?;
            if data.len() > count {
                return Err("read count is smaller than the block".into());
            }
            Ok(data)
        }
        TWRITE => {
            let ([kind, 0, 0, 0], data) = body
                .split_first_chunk::<4>()
                .ok_or("invalid Venti write request")?
            else {
                return Err("invalid Venti write request".into());
            };
            let kind = disk_type(*kind)?;
            if readonly {
                return Err("read only".into());
            }
            let score = if data.is_empty() {
                block_score(data)
            } else {
                lock()?
                    .write(data, kind)
                    .map_err(|error| error.to_string())?
            };
            Ok(score.0.to_vec())
        }
        TSYNC if body.is_empty() => {
            if !readonly {
                lock()?.sync().map_err(|error| error.to_string())?;
            }
            Ok(Vec::new())
        }
        _ => Err("invalid or unsupported Venti request".into()),
    }
}

/// Serve a single connection. Requests share an arena with other connections.
pub fn serve_connection(
    stream: &mut (impl Read + Write),
    server: &Mutex<VentiServer>,
    readonly: bool,
) -> io::Result<()> {
    let version = negotiate(stream)?;
    let hello = read_frame(stream, version)?.ok_or_else(|| invalid("missing Venti hello"))?;
    if hello[..2] != [THELLO, 0] || valid_hello(&hello[2..], version).is_none() {
        return Err(invalid("invalid Venti hello"));
    }
    write_frame(stream, version, THELLO + 1, 0, b"\0\x09anonymous\0\0")?;
    while let Some(frame) = read_frame(stream, version)? {
        let (opcode, tag, body) = (frame[0], frame[1], &frame[2..]);
        if opcode == TGOODBYE && body.is_empty() {
            break;
        }
        match request(server, version, opcode, body, readonly) {
            Ok(data) => write_frame(stream, version, opcode + 1, tag, &data)?,
            Err(error) => {
                let mut body = Vec::with_capacity(2 + error.len());
                body.extend_from_slice(&(error.len() as u16).to_be_bytes());
                body.extend_from_slice(error.as_bytes());
                write_frame(stream, version, RERROR, tag, &body)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VentiServerConfig;
    use plan9_libventi::{blocktype, VentiConn, VentiError};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    fn listen(server: VentiServer, readonly: bool) -> (SocketAddr, JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            serve_connection(&mut stream, &Mutex::new(server), readonly)
        });
        (address, worker)
    }

    #[test]
    fn rust_client_writes_version04_and_version02_reads_after_readonly_restart() {
        let dir =
            std::env::temp_dir().join(alloc::format!("plan9-venti-wire-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let config = VentiServerConfig {
            arena_path: dir.join("archive").to_str().unwrap().into(),
            max_block_size: MAX_BLOCK,
            ..Default::default()
        };
        let mut server = VentiServer::new(config.clone());
        server.init().unwrap();
        let (address, worker) = listen(server, false);
        let mut conn = VentiConn::new(&address.to_string());
        assert_eq!(
            conn.write(b"abc", blocktype::DATA),
            Err(VentiError::NotConnected)
        );
        conn.reconnect().unwrap();
        assert_eq!(conn.version(), "04");
        assert_eq!(conn.sid(), Some("anonymous"));
        conn.ping().unwrap();
        let score = conn.write(b"abc", blocktype::DATA).unwrap();
        assert_eq!(score.to_hex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert!(matches!(
            conn.read(&score, blocktype::ROOT),
            Err(VentiError::ServerError(_))
        ));
        assert_eq!(conn.read(&score, blocktype::DATA).unwrap(), b"abc");
        conn.sync().unwrap();
        conn.close();
        worker.join().unwrap().unwrap();

        let mut server = VentiServer::new(config);
        server.init_read_only().unwrap();
        let (address, worker) = listen(server, true);
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(b"venti-02-wire-test\n").unwrap();
        let mut banner = [0; b"venti-04:02-plan9-rs\n".len()];
        stream.read_exact(&mut banner).unwrap();
        assert_eq!(&banner, b"venti-04:02-plan9-rs\n");
        stream.write_all(b"\0\x0b\x04\0\0\x0202\0\0\0\0\0").unwrap();
        // Read the reply directly with an unsigned 16-bit length.
        let mut hello = [0; 17];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"\0\x0f\x05\0\0\x09anonymous\0\0");

        let mut read = b"\0\x1a\x0c\x23".to_vec();
        read.extend_from_slice(score.as_bytes());
        read.extend_from_slice(&[13, 0, 0, 3]);
        stream.write_all(&read).unwrap();
        let mut reply = [0; 7];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"\0\x05\x0d\x23abc");

        stream.write_all(b"\0\x07\x0e\x24\x0d\0\0\0X").unwrap();
        let mut error = [0; 15];
        stream.read_exact(&mut error).unwrap();
        assert_eq!(&error, b"\0\x0d\x01\x24\0\x09read only");
        stream.write_all(b"\0\x02\x06\0").unwrap();
        worker.join().unwrap().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable plan9port Venti server at PLAN9_VENTI_TEST_ADDRESS"]
    fn rust_client_round_trips_blocks_through_plan9port() {
        let address = std::env::var("PLAN9_VENTI_TEST_ADDRESS").unwrap();
        let mut connection = VentiConn::new(&address);
        connection.reconnect().unwrap();
        let payload: std::vec::Vec<_> = (0..8192).map(|index| (index % 251) as u8).collect();
        let score = connection.write(&payload, blocktype::DATA).unwrap();
        connection.sync().unwrap();
        connection.close();
        connection.reconnect().unwrap();
        assert_eq!(connection.read(&score, blocktype::DATA).unwrap(), payload);
        connection.close();
    }
}
