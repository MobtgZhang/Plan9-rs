//! ChaCha20 random generation with fast key erasure. The caller must supply
//! a 256-bit seed from a trusted source.

use crate::SecurityError;
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use plan9_common::sync::Spinlock;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const SEED_SIZE: usize = 32;

/// A seeded generator that erases the key used for each output block.
pub struct Csprng {
    key: [u8; SEED_SIZE],
    pending: [u8; SEED_SIZE],
    consumed: usize,
}

impl Csprng {
    pub fn new(seed: &[u8; SEED_SIZE]) -> Self {
        Self {
            key: *seed,
            pending: [0; SEED_SIZE],
            consumed: SEED_SIZE,
        }
    }

    /// Mix trusted entropy into the existing key and discard unused output.
    pub fn mix_entropy(&mut self, entropy: &[u8]) {
        if entropy.is_empty() {
            return;
        }
        let mut hash = Sha256::new();
        hash.update(b"Plan 9 CSPRNG reseed");
        hash.update(&self.key);
        hash.update(entropy);
        let mut key = hash.finalize();
        self.key.copy_from_slice(&key);
        key.zeroize();
        self.pending.zeroize();
        self.consumed = SEED_SIZE;
    }

    pub fn fill(&mut self, mut output: &mut [u8]) {
        while !output.is_empty() {
            if self.consumed == SEED_SIZE {
                self.refill();
            }
            let count = output.len().min(SEED_SIZE - self.consumed);
            let take = &mut self.pending[self.consumed..self.consumed + count];
            output[..count].copy_from_slice(take);
            take.zeroize();
            self.consumed += count;
            output = &mut output[count..];
        }
    }

    fn refill(&mut self) {
        // A new key is used for each block. Its first half is retained as the
        // next key and only its second half can leave the generator.
        let mut block = Zeroizing::new([0u8; 64]);
        ChaCha20::new((&self.key).into(), (&[0u8; 12]).into()).apply_keystream(&mut *block);
        self.key.copy_from_slice(&block[..SEED_SIZE]);
        self.pending.copy_from_slice(&block[SEED_SIZE..]);
        self.consumed = 0;
    }
}

impl Drop for Csprng {
    fn drop(&mut self) {
        self.key.zeroize();
        self.pending.zeroize();
    }
}

#[cfg(all(feature = "std", not(target_os = "none")))]
impl Default for Csprng {
    fn default() -> Self {
        let seed = Zeroizing::new(system_seed().expect("system RNG unavailable"));
        Self::new(&seed)
    }
}

#[cfg(not(target_os = "none"))]
fn system_seed() -> Result<[u8; SEED_SIZE], SecurityError> {
    let mut seed = [0; SEED_SIZE];
    getrandom::getrandom(&mut seed).map_err(|_| SecurityError::RandomGenerationFailed)?;
    Ok(seed)
}

#[cfg(target_os = "none")]
fn system_seed() -> Result<[u8; SEED_SIZE], SecurityError> {
    Err(SecurityError::RandomGenerationFailed)
}

// Global CSPRNG instance
static CSPRNG: Spinlock<Option<Csprng>> = Spinlock::new(None);

/// Initialize the global CSPRNG with a seed
///
/// This should be called once during system initialization with
/// a high-entropy seed from a hardware RNG or kernel entropy source.
pub fn init(seed: &[u8; SEED_SIZE]) {
    let mut guard = CSPRNG.lock();
    *guard = Some(Csprng::new(seed));
}

/// Fill buffer with cryptographically secure random bytes
///
/// This is the primary API for random number generation.
///
/// # Security
///
/// The ChaCha20 generator erases past keys to provide backtracking resistance.
///
/// # Example
///
/// ```
/// use plan9_security::random;
///
/// let mut buf = [0u8; 32];
/// random::fill(&mut buf);
/// ```
pub fn fill(buf: &mut [u8]) {
    fill_inner(buf).expect("secure random generator unavailable");
}

/// Fill buffer with random bytes, returning error on failure
pub fn fill_secure(buf: &mut [u8]) -> Result<(), SecurityError> {
    if buf.len() > 1024 * 1024 {
        return Err(SecurityError::InvalidInputLength);
    }
    fill_inner(buf)
}

fn fill_inner(buf: &mut [u8]) -> Result<(), SecurityError> {
    let mut guard = CSPRNG.lock();
    if guard.is_none() {
        let seed = Zeroizing::new(system_seed()?);
        *guard = Some(Csprng::new(&seed));
    }
    if let Some(generator) = guard.as_mut() {
        generator.fill(buf);
    }
    Ok(())
}

/// Add entropy to the global CSPRNG
///
/// This can be called at any time to add additional entropy for
/// backtracking resistance.
pub fn add_entropy(entropy: &[u8]) {
    let mut guard = CSPRNG.lock();
    if let Some(ref mut csprng) = *guard {
        csprng.mix_entropy(entropy);
    }
}

/// Generate a random u32
pub fn u32() -> u32 {
    let mut buf = [0u8; 4];
    fill(&mut buf);
    u32::from_le_bytes(buf)
}

/// Generate a random u64
pub fn u64() -> u64 {
    let mut buf = [0u8; 8];
    fill(&mut buf);
    u64::from_le_bytes(buf)
}

/// Generate a random usize
pub fn usize() -> usize {
    if core::mem::size_of::<usize>() == 8 {
        u64() as usize
    } else {
        u32() as usize
    }
}

/// Generate a random value in the range [0, bound)
pub fn rand_bound(bound: u32) -> u32 {
    if bound == 0 {
        return 0;
    }

    // Rejection sampling for uniform distribution
    let limit = u32::MAX - (u32::MAX % bound);
    loop {
        let r = u32();
        if r < limit {
            return r % bound;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Csprng;

    #[test]
    fn output_excludes_the_next_key() {
        let mut generator = Csprng::new(&[0; 32]);
        let mut output = [0; 32];
        generator.fill(&mut output);
        // The second half of the zero-key, zero-nonce ChaCha20 block.
        assert_eq!(
            output,
            [
                0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8,
                0x4a, 0x37, 0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69,
                0xb2, 0xee, 0x65, 0x86,
            ]
        );
        assert_eq!(&generator.key[..4], &[0x76, 0xb8, 0xe0, 0xad]);
        assert_eq!(generator.pending, [0; 32]);
    }

    #[test]
    fn partial_reads_match_one_read_and_reseed_discards_pending_output() {
        let seed = [3; 32];
        let mut whole = Csprng::new(&seed);
        let mut split = Csprng::new(&seed);
        let mut expected = [0; 97];
        let mut actual = [0; 97];
        whole.fill(&mut expected);
        for chunk in actual.chunks_mut(13) {
            split.fill(chunk);
        }
        assert_eq!(actual, expected);
        split.mix_entropy(&[42; 32]);
        assert_eq!(split.pending, [0; 32]);
        assert_eq!(split.consumed, 32);
        split.fill(&mut actual);
        whole.fill(&mut expected);
        assert_ne!(actual, expected);
    }
}
