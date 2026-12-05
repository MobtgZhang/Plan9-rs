use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    compute_key_block, compute_master_secret, tls12_prf, CipherSuite, ContentType, ExpandedKeys,
    RecordLayer, Role, TlsError, TlsResult, TLS_1_2,
};

const SUITE: CipherSuite = CipherSuite::PskWithChaCha20Poly1305;
const SCSV: u16 = 0x00ff;
const RENEGOTIATION_INFO: u16 = 0xff01;
const MAX_RECORD: usize = 16384;
const MAX_HANDSHAKE: usize = 65536;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const SERVER_KEY_EXCHANGE: u8 = 12;
const SERVER_HELLO_DONE: u8 = 14;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;

pub trait TlsRead {
    fn read_exact(&mut self, bytes: &mut [u8]) -> TlsResult<()>;
}

pub trait TlsWrite {
    fn write_all(&mut self, bytes: &[u8]) -> TlsResult<()>;
}

/// An authenticated TLS application data receiver.
pub struct PskReader(RecordLayer);

impl PskReader {
    /// Return `None` on authenticated close_notify. An incomplete stream is an error.
    pub fn receive(&mut self, transport: &mut impl TlsRead) -> TlsResult<Option<Vec<u8>>> {
        let result = loop {
            match receive_record(&mut self.0, transport, false) {
                Ok((ContentType::ApplicationData, data)) if data.is_empty() => continue,
                Ok((ContentType::ApplicationData, data)) => return Ok(Some(data)),
                Ok((ContentType::Alert, alert)) if alert == [1, 0] => break Ok(None),
                Ok(_) => break Err(TlsError::UnexpectedMessage),
                Err(error) => break Err(error),
            }
        };
        self.0.clear_cipher();
        result
    }
}

/// An authenticated TLS application data sender.
pub struct PskWriter(RecordLayer);

impl PskWriter {
    pub fn send(&mut self, transport: &mut impl TlsWrite, bytes: &[u8]) -> TlsResult<()> {
        for chunk in bytes.chunks(MAX_RECORD) {
            self.write(transport, ContentType::ApplicationData, chunk)?;
        }
        Ok(())
    }

    pub fn close(mut self, transport: &mut impl TlsWrite) -> TlsResult<()> {
        self.write(transport, ContentType::Alert, &[1, 0])
    }

    fn write(
        &mut self,
        transport: &mut impl TlsWrite,
        kind: ContentType,
        data: &[u8],
    ) -> TlsResult<()> {
        let result = send_record(&mut self.0, transport, kind, data);
        if result.is_err() {
            self.0.clear_cipher();
        }
        result
    }
}

/// Perform a TLS 1.2 PSK handshake using a fresh, cryptographically random
/// nonce supplied by the caller. The transport must be exclusively owned by
/// the handshake until it returns both authenticated application directions.
pub fn psk_handshake(
    transport: &mut (impl TlsRead + TlsWrite),
    role: Role,
    identity: &[u8],
    secret: &[u8],
    random: [u8; 32],
) -> TlsResult<(PskReader, PskWriter)> {
    let secret_len = u16::try_from(secret.len()).map_err(|_| TlsError::DecodeError)?;
    if secret_len == 0 || identity.is_empty() || identity.len() > MAX_HANDSHAKE - 2 {
        return Err(TlsError::DecodeError);
    }
    let mut handshake = Handshake::new(transport);
    let (client_random, server_random) = match role {
        Role::Client => (random, handshake.client_hello(random, identity)?),
        Role::Server => (handshake.server_hello(random, identity)?, random),
    };

    let mut premaster = Zeroizing::new(alloc::vec![0; 4 + 2 * secret.len()]);
    premaster[..2].copy_from_slice(&secret_len.to_be_bytes());
    premaster[2 + secret.len()..4 + secret.len()].copy_from_slice(&secret_len.to_be_bytes());
    premaster[4 + secret.len()..].copy_from_slice(secret);
    let master = Zeroizing::new(compute_master_secret(
        &premaster,
        &client_random,
        &server_random,
    ));
    drop(premaster);
    let key_block = Zeroizing::new(compute_key_block(
        &master,
        &server_random,
        &client_random,
        88,
    ));
    let keys = ExpandedKeys::from_key_block(&key_block, SUITE)?;

    match role {
        Role::Client => {
            handshake.send_finished(
                &keys.client_write_key,
                &keys.client_write_iv,
                &master,
                b"client finished",
            )?;
            handshake.receive_finished(
                &keys.server_write_key,
                &keys.server_write_iv,
                &master,
                b"server finished",
            )?;
        }
        Role::Server => {
            handshake.receive_finished(
                &keys.client_write_key,
                &keys.client_write_iv,
                &master,
                b"client finished",
            )?;
            handshake.send_finished(
                &keys.server_write_key,
                &keys.server_write_iv,
                &master,
                b"server finished",
            )?;
        }
    }
    Ok((PskReader(handshake.reader), PskWriter(handshake.writer)))
}

struct Handshake<'a, Transport> {
    transport: &'a mut Transport,
    reader: RecordLayer,
    writer: RecordLayer,
    transcript: Sha256,
    pending: Vec<u8>,
}

impl<'a, Transport: TlsRead + TlsWrite> Handshake<'a, Transport> {
    fn new(transport: &'a mut Transport) -> Self {
        Self {
            transport,
            reader: RecordLayer::new(),
            writer: RecordLayer::new(),
            transcript: Sha256::new(),
            pending: Vec::new(),
        }
    }

    fn client_hello(&mut self, random: [u8; 32], identity: &[u8]) -> TlsResult<[u8; 32]> {
        let mut hello = hello_prefix(random);
        hello.extend_from_slice(&[0, 4]);
        hello.extend_from_slice(&SUITE.code().to_be_bytes());
        hello.extend_from_slice(&SCSV.to_be_bytes());
        hello.extend_from_slice(&[1, 0]);
        self.send_message(CLIENT_HELLO, &hello)?;

        let (_, server_hello) = self.receive_message(&[SERVER_HELLO], false)?;
        let (peer_random, mut rest) = parse_hello(&server_hello)?;
        let suite = take_u16(&mut rest)?;
        if suite != SUITE.code() {
            return Err(TlsError::InvalidCipherSuite(suite));
        }
        if take(&mut rest, 1)? != [0] {
            return Err(TlsError::DecodeError);
        }
        renegotiation_signal(rest, true)?;

        let (kind, mut body) =
            self.receive_message(&[SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE], false)?;
        if kind == SERVER_KEY_EXCHANGE {
            let mut hint = body.as_slice();
            take_vector(&mut hint, 2)?;
            if !hint.is_empty() {
                return Err(TlsError::DecodeError);
            }
            (_, body) = self.receive_message(&[SERVER_HELLO_DONE], false)?;
        }
        if !body.is_empty() || !self.pending.is_empty() {
            return Err(TlsError::UnexpectedMessage);
        }
        let mut exchange = Vec::with_capacity(2 + identity.len());
        exchange.extend_from_slice(&(identity.len() as u16).to_be_bytes());
        exchange.extend_from_slice(identity);
        self.send_message(CLIENT_KEY_EXCHANGE, &exchange)?;
        Ok(peer_random)
    }

    fn server_hello(&mut self, random: [u8; 32], identity: &[u8]) -> TlsResult<[u8; 32]> {
        let (_, client_hello) = self.receive_message(&[CLIENT_HELLO], true)?;
        let (peer_random, mut rest) = parse_hello(&client_hello)?;
        let suites = take_vector(&mut rest, 2)?;
        if suites.len() % 2 != 0 {
            return Err(TlsError::DecodeError);
        }
        if !suites
            .chunks_exact(2)
            .any(|suite| suite == SUITE.code().to_be_bytes())
        {
            return Err(TlsError::InvalidCipherSuite(SUITE.code()));
        }
        if !take_vector(&mut rest, 1)?.contains(&0) || !self.pending.is_empty() {
            return Err(TlsError::UnexpectedMessage);
        }
        let secure_renegotiation = renegotiation_signal(rest, false)?
            || suites
                .chunks_exact(2)
                .any(|suite| suite == SCSV.to_be_bytes());
        let mut hello = hello_prefix(random);
        hello.extend_from_slice(&SUITE.code().to_be_bytes());
        hello.push(0);
        if secure_renegotiation {
            hello.extend_from_slice(&[0, 5, 0xff, 1, 0, 1, 0]);
        }
        self.send_message(SERVER_HELLO, &hello)?;
        self.send_message(SERVER_HELLO_DONE, &[])?;

        let (_, exchange) = self.receive_message(&[CLIENT_KEY_EXCHANGE], false)?;
        let mut rest = exchange.as_slice();
        if take_vector(&mut rest, 2)? != identity || !rest.is_empty() {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(peer_random)
    }

    fn send_message(&mut self, kind: u8, body: &[u8]) -> TlsResult<()> {
        let size = (body.len() as u32).to_be_bytes();
        let mut message = Vec::with_capacity(4 + body.len());
        message.extend_from_slice(&[kind, size[1], size[2], size[3]]);
        message.extend_from_slice(body);
        self.transcript.update(&message);
        for chunk in message.chunks(MAX_RECORD) {
            send_record(
                &mut self.writer,
                self.transport,
                ContentType::Handshake,
                chunk,
            )?;
        }
        Ok(())
    }

    fn receive_message(&mut self, kinds: &[u8], initial: bool) -> TlsResult<(u8, Vec<u8>)> {
        loop {
            if self.pending.len() >= 4 {
                let kind = self.pending[0];
                if !kinds.contains(&kind) {
                    return Err(TlsError::UnexpectedMessage);
                }
                let size =
                    u32::from_be_bytes([0, self.pending[1], self.pending[2], self.pending[3]])
                        as usize;
                if size > MAX_HANDSHAKE {
                    return Err(TlsError::DecodeError);
                }
                let end = 4 + size;
                if self.pending.len() >= end {
                    self.transcript.update(&self.pending[..end]);
                    let body = self.pending[4..end].to_vec();
                    self.pending.drain(..end);
                    return Ok((kind, body));
                }
            }
            let (kind, body) = receive_record(&mut self.reader, self.transport, initial)?;
            if kind != ContentType::Handshake || body.is_empty() {
                return Err(TlsError::UnexpectedMessage);
            }
            self.pending.extend(body);
        }
    }

    fn send_finished(
        &mut self,
        key: &[u8],
        iv: &[u8],
        master: &[u8; 48],
        label: &[u8],
    ) -> TlsResult<()> {
        send_record(
            &mut self.writer,
            self.transport,
            ContentType::ChangeCipherSpec,
            &[1],
        )?;
        self.writer.set_cipher(key, iv, SUITE)?;
        let verify = self.finished_data(master, label);
        self.send_message(FINISHED, &verify[..])
    }

    fn receive_finished(
        &mut self,
        key: &[u8],
        iv: &[u8],
        master: &[u8; 48],
        label: &[u8],
    ) -> TlsResult<()> {
        if !self.pending.is_empty() {
            return Err(TlsError::UnexpectedMessage);
        }
        let (kind, body) = receive_record(&mut self.reader, self.transport, false)?;
        if kind != ContentType::ChangeCipherSpec || body != [1] {
            return Err(TlsError::UnexpectedMessage);
        }
        self.reader.set_cipher(key, iv, SUITE)?;
        let expected = self.finished_data(master, label);
        let (_, received) = self.receive_message(&[FINISHED], false)?;
        if !self.pending.is_empty() || !bool::from(expected[..].ct_eq(&received)) {
            return Err(TlsError::InvalidMac);
        }
        Ok(())
    }

    fn finished_data(&self, master: &[u8; 48], label: &[u8]) -> Zeroizing<[u8; 12]> {
        let mut verify = Zeroizing::new([0; 12]);
        tls12_prf(
            &mut verify[..],
            master,
            label,
            &self.transcript.clone().finalize(),
        );
        verify
    }
}

fn send_record(
    layer: &mut RecordLayer,
    transport: &mut impl TlsWrite,
    kind: ContentType,
    bytes: &[u8],
) -> TlsResult<()> {
    transport.write_all(&layer.encrypt_record(kind, bytes)?)
}

fn receive_record(
    layer: &mut RecordLayer,
    transport: &mut impl TlsRead,
    initial: bool,
) -> TlsResult<(ContentType, Vec<u8>)> {
    let mut header = [0; 5];
    transport.read_exact(&mut header)?;
    let size = u16::from_be_bytes([header[3], header[4]]) as usize;
    if size > MAX_RECORD + 16 {
        return Err(TlsError::RecordOverflow);
    }
    if initial
        && header[0] == ContentType::Handshake as u8
        && header[1] == 3
        && (1..=2).contains(&header[2])
    {
        header[2] = 3;
    }
    let mut frame = alloc::vec![0; 5 + size];
    frame[..5].copy_from_slice(&header);
    transport.read_exact(&mut frame[5..])?;
    layer.decrypt_record(&frame)
}

fn hello_prefix(random: [u8; 32]) -> Vec<u8> {
    let mut hello = Vec::with_capacity(48);
    hello.extend_from_slice(&TLS_1_2.to_be_bytes());
    hello.extend_from_slice(&random);
    hello.push(0);
    hello
}

fn parse_hello(mut hello: &[u8]) -> TlsResult<([u8; 32], &[u8])> {
    let version = take_u16(&mut hello)?;
    if version != TLS_1_2 {
        return Err(TlsError::InvalidVersion(version));
    }
    let random = take(&mut hello, 32)?
        .try_into()
        .map_err(|_| TlsError::DecodeError)?;
    if take_vector(&mut hello, 1)?.len() > 32 {
        return Err(TlsError::DecodeError);
    }
    Ok((random, hello))
}

fn renegotiation_signal(mut rest: &[u8], server: bool) -> TlsResult<bool> {
    if rest.is_empty() {
        return Ok(false);
    }
    let mut extensions = take_vector(&mut rest, 2)?;
    if !rest.is_empty() {
        return Err(TlsError::DecodeError);
    }
    let mut found = false;
    while !extensions.is_empty() {
        let kind = take_u16(&mut extensions)?;
        let data = take_vector(&mut extensions, 2)?;
        if kind == RENEGOTIATION_INFO {
            if found || data != [0] {
                return Err(TlsError::UnexpectedMessage);
            }
            found = true;
        } else if server {
            return Err(TlsError::UnexpectedMessage);
        }
    }
    Ok(found)
}

fn take<'a>(bytes: &mut &'a [u8], count: usize) -> TlsResult<&'a [u8]> {
    let (head, rest) = bytes.split_at_checked(count).ok_or(TlsError::DecodeError)?;
    *bytes = rest;
    Ok(head)
}

fn take_u16(bytes: &mut &[u8]) -> TlsResult<u16> {
    let value = take(bytes, 2)?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn take_vector<'a>(bytes: &mut &'a [u8], length_size: usize) -> TlsResult<&'a [u8]> {
    let count = if length_size == 1 {
        take(bytes, 1)?[0] as usize
    } else {
        take_u16(bytes)? as usize
    };
    take(bytes, count)
}
