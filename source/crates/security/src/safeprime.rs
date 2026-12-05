//! Safe Prime Generation
//!
//! Provides safe prime generation for Diffie-Hellman key exchange and ElGamal
//! cryptographic operations.
//!
//! ## Background
//!
//! A safe prime is a prime p such that (p-1)/2 is also prime. The value (p-1)/2
//! is called a Sophie Germain prime. Safe primes are recommended for DH because
//! they provide better resistance against certain attacks on the discrete logarithm
//! problem.
//!
//! ## Usage
//!
//! ```
//! use plan9_security::safeprime::{generate_dh_params, is_generator, is_safe_prime};
//!
//! // Small parameters for demonstration only; never use them for key exchange.
//! let (p, g) = generate_dh_params(16, 20);
//! assert!(is_safe_prime(&p, 20));
//! assert!(is_generator(&p, &g, &p.shift_right(1)));
//! ```
//!
//! ## Security Notes
//!
//! - For DH key exchange, use primes of at least 2048 bits
//! - The generator g should be a generator of the prime-order subgroup
//! - For standardized DH groups, prefer RFC 3526 or RFC 7919 groups

use crate::bigint::BigInt;
use crate::random::fill;
use alloc::vec;
use alloc::vec::Vec;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::BoxedUint;
use zeroize::Zeroizing;

/// Number of Miller-Rabin iterations for primality testing
const DEFAULT_MR_ITERATIONS: usize = 20;

/// Small primes for trial division pre-screening
pub const SMALL_PRIMES: [u32; 16] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59];

const SAFE_PRIME_SIEVE_LIMIT: usize = 4096;

fn safe_prime_sieve() -> Vec<u32> {
    let mut composite = vec![false; SAFE_PRIME_SIEVE_LIMIT];
    let mut primes = Vec::new();
    for candidate in (3..SAFE_PRIME_SIEVE_LIMIT).step_by(2) {
        if composite[candidate] {
            continue;
        }
        primes.push(candidate as u32);
        for multiple in (candidate * candidate..SAFE_PRIME_SIEVE_LIMIT).step_by(2 * candidate) {
            composite[multiple] = true;
        }
    }
    primes
}

fn passes_safe_prime_sieve(q: &BigInt, p: &BigInt, primes: &[u32]) -> bool {
    primes.iter().all(|&prime| {
        [q, p].into_iter().all(|candidate| {
            candidate.as_digit() == Some(prime) || !candidate.is_divisible_by_u32(prime)
        })
    })
}

/// Generate a random odd number with the specified number of bits
fn random_odd(bits: usize) -> BigInt {
    let bytes_needed = (bits + 7) / 8;
    let mut bytes = vec![0; bytes_needed];
    fill(&mut bytes);

    // Ensure the number has exactly 'bits' bits
    let excess_bits = bytes_needed * 8 - bits;
    if excess_bits > 0 {
        bytes[0] &= 0xFF >> excess_bits;
    }

    // Ensure the number is odd (LSB = 1)
    bytes[bytes_needed - 1] |= 1;

    // Ensure the MSB is set (for correct bit length)
    bytes[0] |= 1 << (7 - excess_bits);

    BigInt::from_bytes_be(&bytes)
}

/// Check if n is divisible by any small prime
pub fn divisible_by_small_prime(n: &BigInt) -> Option<u32> {
    for &prime in &SMALL_PRIMES {
        if n.is_divisible_by_u32(prime) {
            return Some(prime);
        }
    }
    None
}

/// Miller-Rabin primality test
/// Returns true if probably prime, false if definitely composite
fn miller_rabin(n: &BigInt, rounds: usize) -> bool {
    if n.is_negative() || n.is_zero() || n.is_one() {
        return false;
    }
    if n.is_even() {
        return n.as_digit() == Some(2);
    }
    if let Some(prime) = divisible_by_small_prime(n) {
        return n.as_digit() == Some(prime);
    }

    // n-1 = 2^k * m where m is odd
    let n_minus_1 = n.sub(&BigInt::one());
    let mut k = 0usize;
    let mut m = n_minus_1.clone();

    while m.is_even() {
        m = m.shift_right(1);
        k += 1;
    }

    if rounds == 0 {
        return true;
    }
    let limit = n_minus_1.sub(&BigInt::two());
    let bits = limit.bit_length();
    let mut bytes = Zeroizing::new(vec![0; bits.div_ceil(8)]);
    let excess = bytes.len() * 8 - bits;
    let precision = u32::try_from(n.bit_length()).expect("prime candidate too large");
    let to_uint = |value: &BigInt| {
        BoxedUint::from_be_slice(&Zeroizing::new(value.to_bytes_be()), precision)
            .expect("prime test integer exceeds modulus precision")
    };
    let modulus = to_uint(n).to_odd().expect("Miller–Rabin modulus must be odd");
    let params = BoxedMontyParams::new_vartime(modulus);
    let one = BoxedMontyForm::one(params.clone());
    let minus_one = BoxedMontyForm::new(to_uint(&n_minus_1), params.clone());
    let exponent = Zeroizing::new(to_uint(&m));
    let exponent_bits = m.bit_length() as u32;
    let limit = Zeroizing::new(to_uint(&limit));
    let two = to_uint(&BigInt::two());

    'witness: for _ in 0..rounds {
        let base = loop {
            fill(&mut bytes);
            bytes[0] &= 0xff >> excess;
            let value = Zeroizing::new(BoxedUint::from_be_slice(&bytes, precision).unwrap());
            if *value < *limit {
                break value.wrapping_add(&two);
            }
        };
        let base = Zeroizing::new(BoxedMontyForm::new(base, params.clone()));
        let mut power = Zeroizing::new(base.pow_bounded_exp(&exponent, exponent_bits));
        if *power == one || *power == minus_one {
            continue;
        }
        for _ in 1..k {
            *power = power.square();
            if *power == minus_one {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Check if a number is probably prime using Miller-Rabin
pub fn is_probably_prime(n: &BigInt, accuracy: usize) -> bool {
    let accuracy = if accuracy == 0 {
        DEFAULT_MR_ITERATIONS
    } else {
        accuracy
    };
    miller_rabin(n, accuracy)
}

/// Generate a random safe prime p where (p-1)/2 is also prime.
/// A safe prime is useful for Diffie-Hellman key exchange.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the resulting prime p
/// * `accuracy` - Number of Miller-Rabin iterations for primality testing
///
/// # Returns
///
/// A safe prime p
pub fn generate_safe_prime(bits: usize, accuracy: usize) -> BigInt {
    assert!(bits >= 3, "safe prime requires at least three bits");
    if bits == 3 {
        return BigInt::from_u32(7);
    }
    if bits == 4 {
        return BigInt::from_u32(11);
    }
    let accuracy = if accuracy == 0 {
        DEFAULT_MR_ITERATIONS
    } else {
        accuracy
    };

    let sieve = safe_prime_sieve();
    loop {
        let q = random_odd(bits - 1);
        let p = q.shift_left(1).add(&BigInt::one());
        if !passes_safe_prime_sieve(&q, &p, &sieve) {
            continue;
        }
        if miller_rabin(&q, 1) && miller_rabin(&p, 1)
            && miller_rabin(&q, accuracy - 1) && miller_rabin(&p, accuracy - 1)
        {
            return p;
        }
    }
}

/// Generate a random prime suitable for cryptographic use.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the prime
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// A probable prime
pub fn generate_prime(bits: usize, accuracy: usize) -> BigInt {
    assert!(bits >= 2, "prime requires at least two bits");
    loop {
        let candidate = random_odd(bits);
        if is_probably_prime(&candidate, accuracy) {
            return candidate;
        }
    }
}

/// Generate Sophie Germain prime q where p = 2*q + 1 is also prime.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the Sophie Germain prime q
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// (q, p) where p = 2*q + 1 is a safe prime
pub fn generate_sophie_germain(bits: usize, accuracy: usize) -> (BigInt, BigInt) {
    let p = generate_safe_prime(bits.checked_add(1).expect("prime bit length overflow"), accuracy);
    let q = p.sub(&BigInt::one()).shift_right(1);
    (q, p)
}

/// Generate Diffie-Hellman parameters (p, g).
///
/// The generator g has prime order (p-1)/2, not order p-1.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the DH prime
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// (p, g) where p is a safe prime and g is a generator
pub fn generate_dh_params(bits: usize, accuracy: usize) -> (BigInt, BigInt) {
    let p = generate_safe_prime(bits, accuracy);

    let g = find_generator(&p);
    (p, g)
}

/// Generate DH parameters with a preferred generator.
/// Keep it if it generates the prime-order subgroup; otherwise try its square
/// modulo p, then use the default subgroup generator.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the DH prime
/// * `generator` - Preferred subgroup generator
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// (p, g) where p is a safe prime and g is a generator
pub fn generate_dh_params_with_generator(
    bits: usize,
    generator: u32,
    accuracy: usize,
) -> (BigInt, BigInt) {
    let p = generate_safe_prime(bits, accuracy);

    let order = p.shift_right(1);
    let candidate = BigInt::from_u32(generator);
    let square = candidate.mod_mul(&candidate, &p);
    let g = if is_generator(&p, &candidate, &order) {
        candidate
    } else if is_generator(&p, &square, &order) {
        square
    } else {
        find_generator(&p)
    };

    (p, g)
}

/// Find a generator of the prime-order subgroup for a safe prime.
///
/// For a safe prime p >= 5, 4 is a nonidentity square modulo p.
/// The subgroup of squares has prime order, so 4 generates it.
///
///
/// # Arguments
///
/// * `p` - A safe prime
///
/// # Returns
///
/// A generator g of the order-(p-1)/2 subgroup
pub fn find_generator(p: &BigInt) -> BigInt {
    let generator = BigInt::from_u32(4);
    assert!(p.cmp(&generator) > 0, "expected a safe prime >= 5");
    generator
}

/// Check if g is a valid generator for the subgroup of order n.
///
///
/// # Arguments
///
/// * `p` - A previously validated safe prime modulus
/// * `g` - Candidate generator
/// * `n` - Order of the subgroup (typically p-1 or (p-1)/2 for safe primes)
///
/// # Returns
///
/// true if g is a valid generator
pub fn is_generator(p: &BigInt, g: &BigInt, n: &BigInt) -> bool {
    if p.cmp(&BigInt::from_u32(4)) <= 0 || g.cmp(&BigInt::one()) <= 0 || g.cmp(p) >= 0 {
        return false;
    }
    let order = p.shift_right(1);
    if n == &order {
        return g.mod_exp(&order, p).is_one();
    }
    n == &order.shift_left(1)
        && !g.mod_mul(g, p).is_one()
        && !g.mod_exp(&order, p).is_one()
}

/// Verify that p is a safe prime (p prime and (p-1)/2 prime).
///
///
/// # Arguments
///
/// * `p` - The prime to verify
/// * `accuracy` - Miller-Rabin iterations
///
/// # Returns
///
/// true if p is a safe prime
pub fn is_safe_prime(p: &BigInt, accuracy: usize) -> bool {
    // First check if p is prime
    if !is_probably_prime(p, accuracy) {
        return false;
    }

    // Check if (p-1)/2 is prime
    let q = p.sub(&BigInt::one()).div(&BigInt::two());
    is_probably_prime(&q, accuracy)
}

/// Generate ElGamal parameters.
///
/// ElGamal requires a prime p and a generator g of the multiplicative
/// group modulo p. For security, p should be a safe prime.
///
///
/// # Arguments
///
/// * `bits` - Number of bits in the prime
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// (p, g) where p is a safe prime and g is a generator
pub fn generate_elgamal_params(bits: usize, accuracy: usize) -> (BigInt, BigInt) {
    let (p, subgroup_generator) = generate_dh_params(bits, accuracy);
    let generator = p.sub(&subgroup_generator);
    (p, generator)
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_small_safe_prime() {
        // 11 is a safe prime: (11-1)/2 = 5 is prime
        let p = BigInt::from_u32(11);
        assert!(is_safe_prime(&p, 10));
    }

    #[test]
    fn expanded_sieve_preserves_small_primes_and_rejects_larger_factors() {
        let primes = safe_prime_sieve();
        assert!(primes.contains(&4093));
        assert!(!primes.contains(&(61 * 67)));
        assert!(passes_safe_prime_sieve(&BigInt::from_u32(11), &BigInt::from_u32(23), &primes));
        let q = BigInt::from_u32(61 * 67);
        let p = q.shift_left(1).add(&BigInt::one());
        assert!(!passes_safe_prime_sieve(&q, &p, &primes));
        let q = BigInt::from_u32(61);
        let p = BigInt::from_u32(123);
        assert!(!passes_safe_prime_sieve(&q, &p, &primes));
    }

    #[test]
    fn test_safe_prime_candidates() {
        // Known safe primes for verification
        let safe_primes = [
            5u32, // (5-1)/2 = 2
            7,    // (7-1)/2 = 3
            11,   // (11-1)/2 = 5
            23,   // (23-1)/2 = 11
            47,   // (47-1)/2 = 23
            59,   // (59-1)/2 = 29
        ];

        for p in safe_primes {
            let bp = BigInt::from_u32(p);
            assert!(is_safe_prime(&bp, 10), "Expected {} to be a safe prime", p);
        }
    }

    #[test]
    fn test_non_safe_primes() {
        // Primes that are not safe
        let non_safe = [
            13u32, // (13-1)/2 = 6 (not prime)
            17,    // (17-1)/2 = 8 (not prime)
            19,    // (19-1)/2 = 9 (not prime)
        ];

        for p in non_safe {
            let bp = BigInt::from_u32(p);
            assert!(
                !is_safe_prime(&bp, 10),
                "Expected {} NOT to be a safe prime",
                p
            );
        }
    }

    #[test]
    fn rejects_composites_beyond_the_trial_division_bound() {
        let composite = BigInt::from_u32(61 * 67);
        assert!(!is_probably_prime(&composite, 20));
        let prime = BigInt::from_u32(65_537);
        assert!(is_probably_prime(&prime, 20));
        let generated = generate_safe_prime(128, 20);
        assert_eq!(generated.bit_length(), 128);
        assert!(is_safe_prime(&generated, 20));
    }

    #[test]
    #[ignore = "randomized 2048-bit generation; run explicitly in release mode"]
    fn generates_2048_bit_safe_prime() {
        let generated = generate_safe_prime(2048, 20);
        assert_eq!(generated.bit_length(), 2048);
        assert!(is_safe_prime(&generated, 20));
    }

    #[test]
    fn test_generator() {
        for (prime, order) in [(7, 3), (11, 5), (23, 11), (47, 23)] {
            let modulus = BigInt::from_u32(prime);
            let subgroup = BigInt::from_u32(order);
            let g = find_generator(&modulus);
            assert!(is_generator(&modulus, &g, &subgroup));
            assert!(!is_generator(&modulus, &g, &subgroup.shift_left(1)));
            assert!(!is_generator(&modulus, &BigInt::one(), &subgroup));
            assert!(!is_generator(&modulus, &modulus.sub(&BigInt::one()), &subgroup.shift_left(1)));
        }
    }
}
