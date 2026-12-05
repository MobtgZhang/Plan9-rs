//! Hash Functions
//!
//! Implements SHA-256 and SHA-512 hash functions.
//!
//! ## SHA-256
//!
//! SHA-256 produces a 256-bit (32-byte) hash value.
//!
//! ## SHA-512
//!
//! SHA-512 produces a 512-bit (64-byte) hash value.
//!
//! ## Usage
//!
//! ```rust
//! use plan9_security::hash::{sha256, sha512};
//!
//! let data = b"Hello, World!";
//! let hash256 = sha256::hash(data);
//! let hash512 = sha512::hash(data);
//! ```


macro_rules! sha2_module {
    ($module:ident, $algorithm:ident, $size:expr) => {
        pub mod $module {
            use sha2::{Digest, $algorithm};

            pub const SIZE: usize = $size;

            #[derive(Debug, Clone, Default)]
            pub struct State($algorithm);

            impl State {
                pub fn new() -> Self {
                    Self::default()
                }

                pub fn update(&mut self, data: &[u8]) {
                    self.0.update(data);
                }

                pub fn finalize(self) -> [u8; SIZE] {
                    self.0.finalize().into()
                }
            }

            pub fn hash(data: &[u8]) -> [u8; SIZE] {
                $algorithm::digest(data).into()
            }
        }
    };
}

sha2_module!(sha224, Sha224, 28);
sha2_module!(sha256, Sha256, 32);
sha2_module!(sha384, Sha384, 48);
sha2_module!(sha512, Sha512, 64);

/// MD5 hash (legacy support)
pub mod md5 {
    

    /// MD5 output size
    pub const SIZE: usize = 16;

    /// MD5 state
    #[derive(Debug, Clone)]
    pub struct State {
        a: u32,
        b: u32,
        c: u32,
        d: u32,
        /// Input buffer
        buffer: [u8; 64],
        /// Bytes in buffer
        buflen: usize,
        /// Total message length in bits
        total_len: u64,
    }

    impl Default for State {
        fn default() -> Self {
            Self::new()
        }
    }

    // MD5 constants
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    impl State {
        /// Create new MD5 state
        pub fn new() -> Self {
            Self {
                a: 0x67452301,
                b: 0xefcdab89,
                c: 0x98badcfe,
                d: 0x10325476,
                buffer: [0u8; 64],
                buflen: 0,
                total_len: 0,
            }
        }

        /// Update state with data
        pub fn update(&mut self, data: &[u8]) {
            self.total_len += (data.len() as u64) * 8;

            let mut offset = 0;
            while offset < data.len() {
                let remaining = data.len() - offset;
                let needed = 64 - self.buflen;

                if remaining >= needed {
                    // Fill buffer and process
                    self.buffer[self.buflen..64].copy_from_slice(&data[offset..offset + needed]);
                    // Process block - use unsafe to avoid borrow conflict
                    let mut block_copy = [0u8; 64];
                    block_copy.copy_from_slice(&self.buffer);
                    self.process_block(&block_copy);
                    self.buflen = 0;
                    offset += needed;
                } else {
                    // Just fill buffer
                    self.buffer[self.buflen..self.buflen + remaining].copy_from_slice(&data[offset..]);
                    self.buflen += remaining;
                    offset += remaining;
                }
            }
        }

        /// Process a 64-byte block
        fn process_block(&mut self, block: &[u8]) {
            let mut x = [0u32; 16];
            for i in 0..16 {
                x[i] = u32::from_le_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }

            let mut a = self.a;
            let mut b = self.b;
            let mut c = self.c;
            let mut d = self.d;

            // 64 rounds
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | ((!b) & d), i),                          // F = (b & c) | (~b & d)
                    1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),           // F = (d & b) | (~d & c)
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),                      // F = b ^ c ^ d
                    _ => (c ^ (b | (!d)), (7 * i) % 16),                     // F = c ^ (b | ~d)
                };

                let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(x[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f.rotate_right(S[i]));
            }

            self.a = self.a.wrapping_add(a);
            self.b = self.b.wrapping_add(b);
            self.c = self.c.wrapping_add(c);
            self.d = self.d.wrapping_add(d);
        }

        /// Finalize and return hash
        pub fn finalize(mut self) -> [u8; SIZE] {
            // Pad the message
            let padlen = if self.buflen < 56 { 56 - self.buflen } else { 120 - self.buflen };
            let padding = [0u8; 64];
            self.update(&[0x80]);
            self.update(&padding[..padlen - 1]);
            
            // Append length in bits as little-endian
            let len_bytes = self.total_len.to_le_bytes();
            self.update(&len_bytes);

            // Output
            let mut out = [0u8; SIZE];
            out[0..4].copy_from_slice(&self.a.to_le_bytes());
            out[4..8].copy_from_slice(&self.b.to_le_bytes());
            out[8..12].copy_from_slice(&self.c.to_le_bytes());
            out[12..16].copy_from_slice(&self.d.to_le_bytes());
            out
        }
    }

    /// Compute MD5 hash
    pub fn hash(data: &[u8]) -> [u8; SIZE] {
        let mut state = State::new();
        state.update(data);
        state.finalize()
    }

    /// MD5 hasher for use with std::io::Write trait
    #[derive(Debug, Clone, Default)]
    pub struct Hasher {
        state: State,
    }

    impl Hasher {
        /// Create new hasher
        pub fn new() -> Self {
            Self {
                state: State::new(),
            }
        }

        /// Update hash with data
        pub fn update(&mut self, data: &[u8]) {
            self.state.update(data);
        }

        /// Finalize and return hash
        pub fn finalize(self) -> [u8; SIZE] {
            self.state.finalize()
        }
    }
}

