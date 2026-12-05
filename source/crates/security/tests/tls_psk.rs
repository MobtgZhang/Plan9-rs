#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use plan9_security::tls::{psk_handshake, Role, TlsError, TlsRead, TlsResult, TlsWrite};

const SECRET: &[u8] = b"a test-only shared credential";
const IDENTITY: &[u8] = b"p9secret";
const TIMEOUT: Duration = Duration::from_secs(5);

struct Transport<Stream>(Stream);

fn io_error(error: std::io::Error) -> TlsError {
    TlsError::IoError(error.to_string())
}

impl<Stream: Read> TlsRead for Transport<Stream> {
    fn read_exact(&mut self, bytes: &mut [u8]) -> TlsResult<()> {
        self.0.read_exact(bytes).map_err(io_error)
    }
}

impl<Stream: Write> TlsWrite for Transport<Stream> {
    fn write_all(&mut self, bytes: &[u8]) -> TlsResult<()> {
        self.0.write_all(bytes).map_err(io_error)
    }
}

#[test]
fn psk_rejects_wrong_secret_before_returning_application_keys() {
    let (client, server) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    server.set_read_timeout(Some(TIMEOUT)).unwrap();
    let worker = std::thread::spawn(move || {
        psk_handshake(
            &mut Transport(server),
            Role::Server,
            IDENTITY,
            SECRET,
            [2; 32],
        )
    });
    let result = psk_handshake(
        &mut Transport(client),
        Role::Client,
        IDENTITY,
        b"different secret",
        [1; 32],
    );
    assert!(result.is_err());
    assert!(matches!(worker.join().unwrap(), Err(TlsError::InvalidMac)));
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl(mode: &str) -> Command {
    let hex = SECRET
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut command = Command::new("openssl");
    command.args([
        mode,
        "-tls1_2",
        "-cipher",
        "PSK-CHACHA20-POLY1305",
        "-psk_identity",
        "p9secret",
        "-psk",
        &hex,
    ]);
    command
}

fn configure(stream: TcpStream) -> Transport<TcpStream> {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    Transport(stream)
}

#[test]
#[ignore = "requires OpenSSL with the TLS 1.2 PSK ChaCha20 suite"]
fn openssl_client_to_rust_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut peer = Peer(
        openssl("s_client")
            .args([
                "-quiet",
                "-connect",
                &listener.local_addr().unwrap().to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break configure(stream),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("OpenSSL connect: {error}"),
        }
    };
    let (mut read, mut write) =
        psk_handshake(&mut stream, Role::Server, IDENTITY, SECRET, [2; 32]).unwrap();
    peer.0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"hello from OpenSSL\n")
        .unwrap();
    assert_eq!(
        read.receive(&mut stream).unwrap().unwrap(),
        b"hello from OpenSSL\n"
    );
    write.send(&mut stream, b"hello from Rust\n").unwrap();
    write.close(&mut stream).unwrap();
    let mut reply = Vec::new();
    peer.0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut reply)
        .unwrap();
    assert_eq!(reply, b"hello from Rust\n");
    assert_eq!(read.receive(&mut stream).unwrap(), None);
}

#[test]
#[ignore = "requires OpenSSL with the TLS 1.2 PSK ChaCha20 suite"]
fn rust_client_to_openssl_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let _peer = Peer(
        openssl("s_server")
            .args([
                "-nocert",
                "-quiet",
                "-rev",
                "-psk_hint",
                "test hint",
                "-accept",
                &address.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let mut stream = loop {
        match TcpStream::connect(address) {
            Ok(stream) => break configure(stream),
            Err(_) if start.elapsed() < TIMEOUT => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("OpenSSL listen: {error}"),
        }
    };
    let (mut read, mut write) =
        psk_handshake(&mut stream, Role::Client, IDENTITY, SECRET, [1; 32]).unwrap();
    write.send(&mut stream, b"Plan9\n").unwrap();
    assert_eq!(read.receive(&mut stream).unwrap().unwrap(), b"9nalP\n");
    write.close(&mut stream).unwrap();
    assert_eq!(read.receive(&mut stream).unwrap(), None);
}
