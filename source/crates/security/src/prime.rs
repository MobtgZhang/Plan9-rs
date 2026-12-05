//! Prime Number Generation
//!
//! Provides prime number generation for cryptographic operations.
//! This is a Rust port of Plan 9's libsec prime generation functions.
//!
//! ## Features
//!
//! - Random prime generation with Miller-Rabin primality testing
//! - Safe prime generation (p where (p-1)/2 is also prime)
//! - Strong prime generation
//!
//! ## Usage
//!
//! ```rust
//! use plan9_security::prime::{generate_prime, generate_safe_prime};
//!
//! let prime = generate_prime(16, 20);
//! let safe_prime = generate_safe_prime(16, 20);
//! assert!(prime.is_probably_prime(20));
//! assert!(safe_prime.shift_right(1).is_probably_prime(20));
//! ```

use crate::bigint::BigInt;

/// Generate a random probable prime with the specified number of bits.
/// Uses Miller-Rabin primality testing with the specified accuracy.
///
/// # Arguments
///
/// * `bits` - Number of bits in the prime
/// * `accuracy` - Number of Miller-Rabin iterations (default: 20)
///
/// # Returns
///
/// A probable prime number
pub fn generate_prime(bits: usize, accuracy: usize) -> BigInt {
    assert!(bits >= 2, "a prime needs at least two bits");
    let accuracy = if accuracy == 0 { 20 } else { accuracy };
    let high_bit = BigInt::one().shift_left(bits - 1);

    loop {
        let candidate = set_low_bit(&high_bit.add(&BigInt::from_random_bits(bits - 1)));
        if candidate.is_probably_prime(accuracy) {
            return candidate;
        }
    }
}

/// Generate a random safe prime.
/// A safe prime p is such that (p-1)/2 is also prime.
/// Safe primes are useful for Diffie-Hellman key exchange.
///
/// # Arguments
///
/// * `bits` - Number of bits in the prime (result will be 2*q+1 where q is prime)
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// A safe prime p = 2*q + 1 where q is also prime
pub fn generate_safe_prime(bits: usize, accuracy: usize) -> BigInt {
    assert!(bits >= 3, "a safe prime needs at least three bits");
    let accuracy = if accuracy == 0 { 20 } else { accuracy };
    
    let two = BigInt::two();
    let mut q;
    let mut p;
    
    loop {
        // Generate a random prime q for the "sub-prime"
        q = generate_prime(bits - 1, accuracy);
        
        // p = 2*q + 1
        p = q.mul(&two);
        p = p.add(&BigInt::one());
        
        // Check if p is also prime
        if p.is_probably_prime(accuracy) {
            break;
        }
        // If not, try again with a new q
    }
    
    p
}

/// Generate a strong prime using Gordon's algorithm, as in Plan 9.
/// Both p−1 and p+1 have large prime factors and the large prime factor
/// of p−1 also has a large prime factor in its predecessor.
///
/// Strong primes were historically recommended for RSA key generation,
/// though modern guidance suggests this is not strictly necessary.
///
/// # Arguments
///
/// * `bits` - Requested size, with a minimum of 64 bits
/// * `accuracy` - Number of Miller-Rabin iterations
///
/// # Returns
///
/// A strong prime
pub fn generate_strong_prime(bits: usize, accuracy: usize) -> BigInt {
    let bits = bits.max(64);
    let accuracy = if accuracy == 0 { 20 } else { accuracy };
    let one = BigInt::one();
    let minimum = one.shift_left(bits - 1);
    loop {
        let twice_factor = generate_prime(bits - bits / 2 - 16, accuracy).shift_left(1);
        let mut predecessor_factor = twice_factor.shift_left(15).add(&one);
        while !predecessor_factor.is_probably_prime(accuracy) {
            predecessor_factor = predecessor_factor.add(&twice_factor);
        }

        let successor_factor = generate_prime(bits / 2 - 16, accuracy);
        let inverse = successor_factor.mod_exp(&predecessor_factor.sub(&BigInt::two()), &predecessor_factor);
        let step = predecessor_factor.mul(&successor_factor).shift_left(1);
        let mut candidate = successor_factor.mul(&inverse).shift_left(1).sub(&one);
        if candidate.cmp(&minimum) < 0 {
            let steps = minimum.sub(&candidate).add(&step).sub(&one).div(&step);
            candidate = candidate.add(&step.mul(&steps));
        }
        while candidate.bit_length() == bits {
            if candidate.is_probably_prime(accuracy) {
                return candidate;
            }
            candidate = candidate.add(&step);
        }
    }
}

/// Generate a random number using the system-seeded CSPRNG.
///
/// # Arguments
///
/// * `bits` - Number of bits in the random number
///
/// # Returns
///
/// A random BigInt with the specified bit length
pub fn random_bigint(bits: usize) -> BigInt {
    BigInt::from_random_bits(bits)
}

/// Generate a random BigInt in the range [0, max)
pub fn random_in_range(max: &BigInt) -> BigInt {
    if max.is_zero() || max.is_negative() {
        return BigInt::zero();
    }
    
    let bits = max.sub(&BigInt::one()).bit_length();
    loop {
        let candidate = BigInt::from_random_bits(bits);
        if candidate.cmp(max) < 0 {
            return candidate;
        }
    }
}

/// Small prime sieve for pre-screening
/// Returns true if n is divisible by any small prime
pub fn divisible_by_small_prime(n: &BigInt) -> Option<u32> {
    // Small primes to check
    let small_primes = [
        3u32, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
        53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
        127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199,
    ];
    
    for &prime in &small_primes {
        if n.is_divisible_by_u32(prime) {
            return Some(prime);
        }
    }
    
    None
}

// =========================================================================
// Helper functions
// =========================================================================

/// Set the least significant bit (make odd)
fn set_low_bit(n: &BigInt) -> BigInt {
    if n.is_even() {
        n.add(&BigInt::one())
    } else {
        n.clone()
    }
}

