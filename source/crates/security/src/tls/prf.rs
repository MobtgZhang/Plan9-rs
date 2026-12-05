//! TLS PRF (Pseudo-Random Function)
//!
//! Implements the TLS PRF functions for key derivation.

use super::TlsError;
use crate::md5::hmac_md5;
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// TLS PRF output size
pub const TLS_PRF_OUTPUT_SIZE: usize = 48;

/// Master secret size
pub const MASTER_SECRET_SIZE: usize = 48;

/// Pre-master secret size
pub const PREMASTER_SECRET_SIZE: usize = 48;

/// TLS 1.0/1.1 PRF using MD5 + SHA-1
///
/// This is the legacy PRF used in TLS 1.0 and 1.1.
/// It works by computing:
///   PRF(secret, label, seed) = P_MD5(S1, label + seed) XOR P_SHA1(S2, label + seed)
/// where S1 and S2 are the first and second halves of the secret.
pub fn tls10_prf(output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    let half = secret.len().div_ceil(2);
    let label_seed = [label, seed].concat();
    let mut sha1 = Zeroizing::new(alloc::vec![0; output.len()]);
    let sha1_key = Hmac::<Sha1>::new_from_slice(&secret[secret.len() - half..])
        .expect("HMAC accepts any key length");
    p_hash(output, &label_seed, |bytes| {
        hmac_md5(&secret[..half], bytes)
    });
    p_hash(&mut sha1, &label_seed, |bytes| {
        let mut state = sha1_key.clone();
        state.update(bytes);
        state.finalize().into_bytes().into()
    });
    for (out, mask) in output.iter_mut().zip(sha1.iter()) {
        *out ^= mask;
    }
}

/// TLS 1.2 PRF for cipher suites using SHA-256.
pub fn tls12_prf(output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    let key = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    p_hash(output, &[label, seed].concat(), |bytes| {
        let mut state = key.clone();
        state.update(bytes);
        state.finalize().into_bytes().into()
    });
}

fn p_hash<const N: usize>(output: &mut [u8], seed: &[u8], mac: impl Fn(&[u8]) -> [u8; N]) {
    let mut input = Zeroizing::new(alloc::vec![0; N + seed.len()]);
    let mut chaining = Zeroizing::new(mac(seed));
    input[N..].copy_from_slice(seed);
    for chunk in output.chunks_mut(N) {
        input[..N].copy_from_slice(&chaining[..]);
        let block = Zeroizing::new(mac(&input));
        chunk.copy_from_slice(&block[..chunk.len()]);
        *chaining = mac(&chaining[..]);
    }
}

/// Compute the master secret
///
/// master_secret = PRF(premaster_secret, "master secret", client_random + server_random)
pub fn compute_master_secret(
    premaster: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 48] {
    let label = b"master secret";
    let seed = [client_random.as_slice(), server_random.as_slice()].concat();

    let mut master = [0u8; 48];
    tls12_prf(&mut master, premaster, label, &seed);
    master
}

/// Compute the key block
pub fn compute_key_block(
    master_secret: &[u8; 48],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    needed: usize,
) -> alloc::vec::Vec<u8> {
    let mut key_block = alloc::vec![0; needed];
    tls12_prf(
        &mut key_block,
        master_secret,
        b"key expansion",
        &[server_random.as_slice(), client_random.as_slice()].concat(),
    );
    key_block
}

/// Expand the key block into individual keys
pub struct ExpandedKeys {
    pub client_write_mac_key: Vec<u8>,
    pub server_write_mac_key: Vec<u8>,
    pub client_write_key: Vec<u8>,
    pub server_write_key: Vec<u8>,
    pub client_write_iv: Vec<u8>,
    pub server_write_iv: Vec<u8>,
}

impl Drop for ExpandedKeys {
    fn drop(&mut self) {
        self.client_write_mac_key.zeroize();
        self.server_write_mac_key.zeroize();
        self.client_write_key.zeroize();
        self.server_write_key.zeroize();
        self.client_write_iv.zeroize();
        self.server_write_iv.zeroize();
    }
}

impl ExpandedKeys {
    pub fn from_key_block(mut key_block: &[u8], suite: CipherSuite) -> Result<Self, TlsError> {
        if matches!(suite, CipherSuite::Unknown(_)) {
            return Err(TlsError::InvalidCipherSuite(suite.code()));
        }
        let (mac, key, iv) = (
            suite.mac_key_len(),
            suite.enc_key_len(),
            suite.fixed_iv_len(),
        );
        if key_block.len() < 2 * (mac + key + iv) {
            return Err(TlsError::DecodeError);
        }
        let mut take = |len| {
            let (head, tail) = key_block.split_at(len);
            key_block = tail;
            head.to_vec()
        };
        Ok(Self {
            client_write_mac_key: take(mac),
            server_write_mac_key: take(mac),
            client_write_key: take(key),
            server_write_key: take(key),
            client_write_iv: take(iv),
            server_write_iv: take(iv),
        })
    }
}

/// Cipher suite definitions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    RsaWithAes128CbcSha,
    RsaWithAes256CbcSha,
    PskWithChaCha20Poly1305,
    Unknown(u16),
}

impl CipherSuite {
    pub fn from_code(code: u16) -> Self {
        match code {
            0x002F => CipherSuite::RsaWithAes128CbcSha,
            0x0035 => CipherSuite::RsaWithAes256CbcSha,
            0xCCAB => CipherSuite::PskWithChaCha20Poly1305,
            other => CipherSuite::Unknown(other),
        }
    }

    pub fn code(&self) -> u16 {
        match self {
            CipherSuite::RsaWithAes128CbcSha => 0x002F,
            CipherSuite::RsaWithAes256CbcSha => 0x0035,
            CipherSuite::PskWithChaCha20Poly1305 => 0xCCAB,
            CipherSuite::Unknown(code) => *code,
        }
    }

    pub fn mac_key_len(&self) -> usize {
        self.mac_algorithm().mac_len()
    }

    pub fn enc_key_len(&self) -> usize {
        match self {
            CipherSuite::RsaWithAes128CbcSha => 16,
            CipherSuite::RsaWithAes256CbcSha | CipherSuite::PskWithChaCha20Poly1305 => 32,
            CipherSuite::Unknown(_) => 16,
        }
    }

    pub fn fixed_iv_len(&self) -> usize {
        match self {
            CipherSuite::PskWithChaCha20Poly1305 => 12,
            _ => 0,
        }
    }

    pub fn bulk_cipher(&self) -> BulkCipher {
        match self {
            CipherSuite::PskWithChaCha20Poly1305 => BulkCipher::ChaCha20,
            CipherSuite::Unknown(_) => BulkCipher::Null,
            _ => BulkCipher::Aes,
        }
    }

    pub fn mac_algorithm(&self) -> MacAlgorithm {
        match self {
            CipherSuite::PskWithChaCha20Poly1305 | CipherSuite::Unknown(_) => MacAlgorithm::Null,
            _ => MacAlgorithm::HmacSha1,
        }
    }
}

/// Bulk cipher types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkCipher {
    Null,
    Rc4,
    TripleDes,
    Aes,
    ChaCha20,
}

/// MAC algorithm types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    Null,
    HmacMd5,
    HmacSha1,
    HmacSha256,
    HmacSha384,
}

impl MacAlgorithm {
    pub fn mac_len(&self) -> usize {
        match self {
            MacAlgorithm::Null => 0,
            MacAlgorithm::HmacMd5 => 16,
            MacAlgorithm::HmacSha1 => 20,
            MacAlgorithm::HmacSha256 => 32,
            MacAlgorithm::HmacSha384 => 48,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_prf(prf: fn(&mut [u8], &[u8], &[u8], &[u8]), expected: &str) {
        use core::fmt::Write;
        let mut output = [0; 48];
        prf(&mut output, b"odd secret!", b"test label", b"test seed");
        let mut text = alloc::string::String::new();
        for byte in output {
            write!(text, "{byte:02x}").unwrap();
        }
        assert_eq!(text, expected);
    }

    #[test]
    fn tls_prfs_match_reference_vectors() {
        check_prf(tls10_prf, "22aeeeadd8ed7bcb9fc453ad2351f2a03407c49437b7bc2e185a3981e4c0060d43c0016292ed3554f8196ce655b7df29");
        check_prf(tls12_prf, "cd99c21e3144d817e8945647e566cdaa59fe302b595455aa4c0d70ed1389966ae3864398ce2afd704c0ef9b1d9d912c2");
    }

    #[test]
    fn tls12_psk_splits_traffic_keys_in_wire_order() {
        let bytes: Vec<u8> = (0..88).collect();
        let suite = CipherSuite::PskWithChaCha20Poly1305;
        let keys = ExpandedKeys::from_key_block(&bytes, suite).unwrap();
        assert!(keys.client_write_mac_key.is_empty());
        assert!(keys.server_write_mac_key.is_empty());
        assert_eq!(keys.client_write_key, bytes[..32]);
        assert_eq!(keys.server_write_key, bytes[32..64]);
        assert_eq!(keys.client_write_iv, bytes[64..76]);
        assert_eq!(keys.server_write_iv, bytes[76..88]);
        assert!(matches!(
            ExpandedKeys::from_key_block(&bytes[..87], suite),
            Err(TlsError::DecodeError)
        ));
    }
}
