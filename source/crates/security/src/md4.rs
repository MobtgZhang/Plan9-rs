//! MD4 Hash Implementation
//!
//! Implements the MD4 cryptographic hash function.
//!
//! **Note**: MD4 is considered cryptographically broken and should not be used
//! for security purposes. It is implemented here only for legacy protocol compatibility,
//! specifically NTLM authentication used in SMB/CIFS protocols.
//!
//! ## Algorithm Overview
//!
//! - 128-bit hash output
//! - 3 rounds of 16 operations each (48 rounds total)
//! - Uses three nonlinear functions F, G, H
//! - Little-endian byte order for message padding


extern crate alloc;

/// MD4 digest output size
pub const DIGEST_SIZE: usize = 16;

/// MD4 block size in bytes
pub const BLOCK_SIZE: usize = 64;

/// MD4 state
#[derive(Debug, Clone)]
pub struct MD4 {
    /// State variables (A, B, C, D)
    state: [u32; 4],
    /// Message length counter
    count: u64,
    /// Input buffer
    buffer: [u8; 64],
    /// Buffered bytes count
    buffer_len: usize,
}

impl MD4 {
    /// Create a new MD4 hasher
    pub fn new() -> Self {
        MD4 {
            state: [0x67452301u32, 0xEFCDAB89u32, 0x98BADCFEu32, 0x10325476u32],
            count: 0,
            buffer: [0u8; 64],
            buffer_len: 0,
        }
    }

    /// Update the hasher with data
    pub fn update(&mut self, data: &[u8]) {
        self.count = self.count.wrapping_add(data.len() as u64);
        for &byte in data {
            self.buffer[self.buffer_len] = byte;
            self.buffer_len += 1;

            if self.buffer_len == 64 {
                self.process_block();
                self.buffer_len = 0;
            }
        }
    }

    /// Finalize and return the digest
    pub fn finalize(self) -> [u8; 16] {
        let mut hasher = self;
        hasher.finalize_internal();
        let mut result = [0u8; 16];
        for (i, &val) in hasher.state.iter().enumerate() {
            result[i * 4..i * 4 + 4].copy_from_slice(&val.to_le_bytes());
        }
        result
    }

    /// Get the current state (for HMAC)
    pub fn state(&self) -> [u32; 4] {
        self.state
    }

    /// Set the state (for HMAC)
    pub fn set_state(&mut self, state: [u32; 4]) {
        self.state = state;
    }

    /// Get the count
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Set the count
    pub fn set_count(&mut self, count: u64) {
        self.count = count;
    }

    /// Get the buffer
    pub fn buffer(&self) -> &[u8] {
        &self.buffer[..self.buffer_len]
    }

    /// Set the buffer
    pub fn set_buffer(&mut self, data: &[u8], len: usize) {
        self.buffer[..len].copy_from_slice(&data[..len]);
        self.buffer_len = len;
    }

    fn finalize_internal(&mut self) {
        let bits = self.count.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        self.buffer[self.buffer_len..].fill(0);
        if self.buffer_len > 56 {
            self.process_block();
            self.buffer.fill(0);
        }
        self.buffer[56..].copy_from_slice(&bits.to_le_bytes());
        self.process_block();
    }

    fn process_block(&mut self) {
        const WORD_ORDER: [[usize; 16]; 3] = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
            [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
        ];
        const ROTATIONS: [[u32; 4]; 3] = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
        const CONSTANTS: [u32; 3] = [0, 0x5a827999, 0x6ed9eba1];
        let mut words = [0u32; 16];
        for (word, bytes) in words.iter_mut().zip(self.buffer.chunks_exact(4)) {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }

        let [mut first, mut second, mut third, mut fourth] = self.state;
        for round in 0..3 {
            for (step, word) in WORD_ORDER[round].iter().enumerate() {
                let mix = match round {
                    0 => (second & third) | (!second & fourth),
                    1 => (second & third) | (second & fourth) | (third & fourth),
                    _ => second ^ third ^ fourth,
                };
                let next = first.wrapping_add(mix).wrapping_add(words[*word])
                    .wrapping_add(CONSTANTS[round]).rotate_left(ROTATIONS[round][step % 4]);
                (first, second, third, fourth) = (fourth, next, second, third);
            }
        }
        for (word, update) in self.state.iter_mut().zip([first, second, third, fourth]) {
            *word = word.wrapping_add(update);
        }
    }
}

impl Default for MD4 {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute MD4 hash of data
pub fn hash(data: &[u8]) -> [u8; 16] {
    let mut hasher = MD4::new();
    hasher.update(data);
    hasher.finalize()
}

/// Compute MD4 hash and return as a hex string
pub fn hash_hex(data: &[u8]) -> alloc::string::String {
    let digest = hash(data);
    let mut hex = alloc::string::String::with_capacity(digest.len() * 2);
    for &b in digest.iter() {
        hex.push_str(&alloc::format!("{:02x}", b));
    }
    hex
}

/// HMAC-MD4
pub fn hmac_md4(key: &[u8], data: &[u8]) -> [u8; 16] {
    let block_size = 64;
    let _output_size = 16;

    // If key is longer than block size, hash it
    let key = if key.len() > block_size {
        hash(key).to_vec()
    } else {
        key.to_vec()
    };

    // Pad key with zeros to block size
    let mut padded_key = key;
    padded_key.resize(block_size, 0);

    // Create inner and outer keys
    let mut inner_key = [0u8; 64];
    let mut outer_key = [0u8; 64];
    for i in 0..64 {
        inner_key[i] = padded_key[i] ^ 0x36;
        outer_key[i] = padded_key[i] ^ 0x5C;
    }

    // Inner hash
    let mut inner_hasher = MD4::new();
    inner_hasher.update(&inner_key);
    inner_hasher.update(data);
    let inner_hash = inner_hasher.finalize();

    // Outer hash
    let mut outer_hasher = MD4::new();
    outer_hasher.update(&outer_key);
    outer_hasher.update(&inner_hash);
    outer_hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md4_empty() {
        // MD4 of empty string
        let result = hash(b"");
        // Expected: 31d6cfe0d16ae931b73c59d7e0c089c0
        assert_eq!(
            result,
            [
                0x31, 0xD6, 0xCF, 0xE0, 0xD1, 0x6A, 0xE9, 0x31, 0xB7, 0x3C, 0x59, 0xD7, 0xE0, 0xC0,
                0x89, 0xC0
            ]
        );
    }

    #[test]
    fn test_md4_abc() {
        // MD4 of "abc"
        let result = hash(b"abc");
        // Expected: a448017aaf21d8525fc10ae87aa6729d
        assert_eq!(
            result,
            [
                0xA4, 0x48, 0x01, 0x7A, 0xAF, 0x21, 0xD8, 0x52, 0x5F, 0xC1, 0x0A, 0xE8, 0x7A, 0xA6,
                0x72, 0x9D
            ]
        );
    }

    #[test]
    fn test_md4_message() {
        // MD4 of "message digest"
        let result = hash(b"message digest");
        // Expected: d9130a8164549fe818874806e1c7014b
        assert_eq!(
            result,
            [
                0xD9, 0x13, 0x0A, 0x81, 0x64, 0x54, 0x9F, 0xE8, 0x18, 0x87, 0x48, 0x06, 0xE1, 0xC7,
                0x01, 0x4B
            ]
        );
    }
}
