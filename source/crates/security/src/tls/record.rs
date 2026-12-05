//! TLS Record Layer
//!
//! Implements the TLS record layer for encrypting and decrypting records.

use crate::tls::error::{AlertDescription, AlertLevel, TlsError};
use crate::tls::prf::CipherSuite;
use alloc::vec::Vec;
use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce, Tag};

const VERSION: u16 = 0x0303;
const HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 16384;
const TAG: usize = 16;

/// TLS record types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl TryFrom<u8> for ContentType {
    type Error = TlsError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            20 => Ok(ContentType::ChangeCipherSpec),
            21 => Ok(ContentType::Alert),
            22 => Ok(ContentType::Handshake),
            23 => Ok(ContentType::ApplicationData),
            _ => Err(TlsError::DecodeError),
        }
    }
}

impl From<ContentType> for u8 {
    fn from(ct: ContentType) -> Self {
        ct as u8
    }
}

/// TLS record layer state for one direction of a connection.
pub struct RecordLayer {
    state: CipherState,
    sequence_number: u64,
}

enum CipherState {
    Plaintext,
    Protected {
        cipher: ChaCha20Poly1305,
        iv: [u8; 12],
    },
    Closed,
}

impl RecordLayer {
    pub fn new() -> Self {
        RecordLayer {
            state: CipherState::Plaintext,
            sequence_number: 0,
        }
    }

    pub fn set_cipher(
        &mut self,
        key: &[u8],
        iv: &[u8],
        suite: CipherSuite,
    ) -> Result<(), TlsError> {
        if !matches!(self.state, CipherState::Plaintext) {
            return Err(TlsError::UnexpectedMessage);
        }
        if suite != CipherSuite::PskWithChaCha20Poly1305 {
            self.state = CipherState::Closed;
            return Err(TlsError::InvalidCipherSuite(suite.code()));
        }
        let (Ok(cipher), Ok(iv)) = (ChaCha20Poly1305::new_from_slice(key), iv.try_into()) else {
            self.state = CipherState::Closed;
            return Err(TlsError::DecodeError);
        };
        self.state = CipherState::Protected { cipher, iv };
        self.sequence_number = 0;
        Ok(())
    }

    pub fn clear_cipher(&mut self) {
        self.state = CipherState::Closed;
    }

    pub fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    pub fn encrypt_record(
        &mut self,
        content_type: ContentType,
        data: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        if data.len() > MAX_PLAINTEXT {
            return Err(TlsError::RecordOverflow);
        }
        let seq = self.sequence_number;
        let mut record = Vec::with_capacity(HEADER + data.len() + TAG);
        record.push(content_type.into());
        record.extend_from_slice(&VERSION.to_be_bytes());
        match &self.state {
            CipherState::Plaintext if content_type != ContentType::ApplicationData => {
                record.extend_from_slice(&(data.len() as u16).to_be_bytes());
                record.extend_from_slice(data);
            }
            CipherState::Plaintext => return Err(TlsError::UnexpectedMessage),
            CipherState::Protected { cipher, iv } if seq < u64::MAX => {
                record.extend_from_slice(&((data.len() + TAG) as u16).to_be_bytes());
                record.extend_from_slice(data);
                let nonce = nonce(*iv, seq);
                let aad = additional_data(seq, content_type, data.len());
                let tag = cipher
                    .encrypt_in_place_detached(&nonce, &aad, &mut record[HEADER..])
                    .map_err(|_| TlsError::EncryptionFailed)?;
                record.extend_from_slice(&tag);
                self.sequence_number += 1;
            }
            _ => return Err(TlsError::ConnectionClosed),
        }
        Ok(record)
    }

    pub fn decrypt_record(&mut self, data: &[u8]) -> Result<(ContentType, Vec<u8>), TlsError> {
        let result = self.open_record(data);
        if result.is_err() {
            self.state = CipherState::Closed;
        }
        result
    }

    fn open_record(&mut self, data: &[u8]) -> Result<(ContentType, Vec<u8>), TlsError> {
        if data.len() < HEADER {
            return Err(TlsError::DecodeError);
        }
        let version = u16::from_be_bytes([data[1], data[2]]);
        if version != VERSION {
            return Err(TlsError::InvalidVersion(version));
        }
        let content_type = ContentType::try_from(data[0])?;
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;
        if data.len() != HEADER + length {
            return Err(TlsError::DecodeError);
        }
        let seq = self.sequence_number;
        match &self.state {
            CipherState::Plaintext if length > MAX_PLAINTEXT => Err(TlsError::RecordOverflow),
            CipherState::Plaintext if content_type == ContentType::ApplicationData => {
                Err(TlsError::UnexpectedMessage)
            }
            CipherState::Plaintext => Ok((content_type, data[HEADER..].to_vec())),
            CipherState::Protected { cipher, iv } if seq < u64::MAX => {
                let len = length.checked_sub(TAG).ok_or(TlsError::InvalidMac)?;
                if len > MAX_PLAINTEXT {
                    return Err(TlsError::RecordOverflow);
                }
                let mut plaintext = data[HEADER..HEADER + len].to_vec();
                let aad = additional_data(seq, content_type, len);
                let tag = Tag::from_slice(&data[HEADER + len..]);
                cipher
                    .decrypt_in_place_detached(&nonce(*iv, seq), &aad, &mut plaintext, tag)
                    .map_err(|_| TlsError::InvalidMac)?;
                self.sequence_number += 1;
                Ok((content_type, plaintext))
            }
            _ => Err(TlsError::ConnectionClosed),
        }
    }

    /// Build a handshake record
    pub fn build_handshake_record(
        &mut self,
        _msg_type: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        self.encrypt_record(ContentType::Handshake, data)
    }

    /// Build an alert record
    pub fn build_alert_record(
        &mut self,
        level: AlertLevel,
        desc: AlertDescription,
    ) -> Result<Vec<u8>, TlsError> {
        let data = [level as u8, desc as u8];
        self.encrypt_record(ContentType::Alert, &data)
    }

    /// Build an application data record
    pub fn build_application_record(&mut self, data: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.encrypt_record(ContentType::ApplicationData, data)
    }
}

fn nonce(mut iv: [u8; 12], sequence: u64) -> Nonce {
    for (byte, mask) in iv[4..].iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= mask;
    }
    iv.into()
}

fn additional_data(sequence: u64, content_type: ContentType, len: usize) -> [u8; 13] {
    let mut aad = [0; 13];
    aad[..8].copy_from_slice(&sequence.to_be_bytes());
    aad[8] = content_type.into();
    aad[9..11].copy_from_slice(&VERSION.to_be_bytes());
    aad[11..].copy_from_slice(&(len as u16).to_be_bytes());
    aad
}

impl Default for RecordLayer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected() -> RecordLayer {
        let key = core::array::from_fn::<u8, 32, _>(|index| index as u8);
        let iv = core::array::from_fn::<u8, 12, _>(|index| index as u8);
        let mut layer = RecordLayer::new();
        layer
            .set_cipher(&key, &iv, CipherSuite::PskWithChaCha20Poly1305)
            .unwrap();
        layer
    }

    #[test]
    fn tls12_chacha_matches_reference_record_and_rejects_replay() {
        let mut send = protected();
        let mut receive = protected();
        let first = send
            .encrypt_record(ContentType::Handshake, b"finished")
            .unwrap();
        assert_eq!(receive.decrypt_record(&first).unwrap().1, b"finished");
        let second = send.build_application_record(b"Plan 9 TLS record").unwrap();
        assert_eq!(
            second,
            [
                0x17, 0x03, 0x03, 0x00, 0x21, 0x16, 0xcd, 0x2a, 0x02, 0x94, 0x5f, 0xc8, 0x3c, 0xb9,
                0x7c, 0x38, 0xf2, 0xaa, 0x27, 0x49, 0xa8, 0x31, 0x9e, 0x28, 0x67, 0xe5, 0x9e, 0x4f,
                0x03, 0x89, 0x88, 0x0c, 0x4a, 0x1d, 0x85, 0x01, 0x7d, 0xbe,
            ]
        );
        assert_eq!(
            receive.decrypt_record(&second).unwrap().1,
            b"Plan 9 TLS record"
        );
        assert_eq!(receive.decrypt_record(&second), Err(TlsError::InvalidMac));
        assert_eq!(
            receive.decrypt_record(&second),
            Err(TlsError::ConnectionClosed)
        );
    }

    #[test]
    fn application_records_require_a_cipher_and_respect_limits() {
        let mut plain = RecordLayer::new();
        assert_eq!(
            plain.build_application_record(b"hello"),
            Err(TlsError::UnexpectedMessage)
        );
        assert_eq!(
            plain.decrypt_record(b"\x17\x03\x03\0\x05hello"),
            Err(TlsError::UnexpectedMessage)
        );
        let mut send = protected();
        let mut receive = protected();
        let data = alloc::vec![7; MAX_PLAINTEXT + 1];
        assert_eq!(
            send.build_application_record(&data),
            Err(TlsError::RecordOverflow)
        );
        let record = send
            .build_application_record(&data[..MAX_PLAINTEXT])
            .unwrap();
        assert_eq!(
            receive.decrypt_record(&record).unwrap().1,
            data[..MAX_PLAINTEXT]
        );
        send.sequence_number = u64::MAX;
        assert_eq!(
            send.build_application_record(b"next"),
            Err(TlsError::ConnectionClosed)
        );
    }
}
