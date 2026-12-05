//! RSA Public Key Cryptography
//!
//! Implements RSA key generation, encryption, and decryption.
//!
//! The private primitive uses fixed-width Montgomery exponentiation with RSA
//! blinding and validates the result with the public exponent. Key generation
//! has not been side-channel audited. Use fixed-width output when the plaintext
//! is secret; the legacy `decrypt` API releases its unpadded length. These are
//! raw RSA primitives, not OAEP encryption or PSS signatures.
//!
//! ## Usage
//!
//! ```no_run
//! use plan9_security::rsa::RSAKeyPair;
//!
//! let (private, public) = RSAKeyPair::generate(2048, 65537);
//! let ciphertext = public.encrypt(b"Hello");
//! let plaintext = private.decrypt(&ciphertext).unwrap();
//! ```

use crate::bigint::BigInt;
use crate::prime::generate_prime;
use crate::SecurityError;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::BoxedUint;
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroizing;

/// RSA public key
#[derive(Clone, Debug)]
pub struct RSAPublicKey {
    /// Modulus (n = p * q)
    pub n: BigInt,
    /// Public exponent (e)
    pub e: BigInt,
}

/// RSA private key
#[derive(Clone)]
pub struct RSAKeyPair {
    /// Public key
    pub public: RSAPublicKey,
    d: Zeroizing<BoxedUint>,
    e: BoxedUint,
    width: usize,
    params: Arc<BoxedMontyParams>,
}

impl core::fmt::Debug for RSAKeyPair {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RSAKeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl RSAKeyPair {
    /// Generate a new RSA key pair
    ///
    /// # Arguments
    ///
    /// * `bits` - Key size in bits (recommended: 2048 or higher)
    /// * `e` - Public exponent (default: 65537)
    pub fn generate(bits: usize, e: u32) -> (Self, RSAPublicKey) {
        assert!(bits >= 16, "RSA modulus is too small");
        assert!(
            e >= 3 && e % 2 == 1,
            "RSA public exponent must be odd and at least three"
        );
        let e = BigInt::from_u64(e as u64);
        let (n, d) = loop {
            let p = generate_prime(bits / 2, 20);
            let q = generate_prime(bits.div_ceil(2), 20);
            if p == q {
                continue;
            }
            let phi = p.sub(&BigInt::one()).mul(&q.sub(&BigInt::one()));
            if let Some(d) = e.mod_inverse(&phi) {
                break (p.mul(&q), d);
            }
        };
        let public = RSAPublicKey { n, e };
        let private = Self::from_exponent(public.clone(), &d);
        (private, public)
    }

    fn from_exponent(public: RSAPublicKey, d: &BigInt) -> Self {
        let modulus = public.n.to_bytes_be();
        let width = modulus.len();
        let precision =
            u32::try_from(width.checked_mul(8).unwrap()).expect("RSA modulus too large");
        let modulus = BoxedUint::from_be_slice(&modulus, precision)
            .unwrap()
            .to_odd()
            .expect("RSA modulus must be odd");
        let exponent = public.e.to_bytes_be();
        let e_precision = u32::try_from(exponent.len() * 8).unwrap();
        Self {
            public,
            width,
            d: Zeroizing::new(
                BoxedUint::from_be_slice(&Zeroizing::new(d.to_bytes_be()), precision).unwrap(),
            ),
            e: BoxedUint::from_be_slice(&exponent, e_precision).unwrap(),
            params: Arc::new(BoxedMontyParams::new_vartime(modulus)),
        }
    }

    /// Encrypt a message using the public key (uses public exponent)
    pub fn encrypt_public(&self, message: &[u8]) -> Vec<u8> {
        let m = BigInt::from_bytes_be(message);
        let c = m.mod_exp(&self.public.e, &self.public.n);
        c.to_bytes_be()
    }

    /// Decrypt a raw ciphertext. The legacy minimal encoding reveals its result length.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, SecurityError> {
        let result = Zeroizing::new(self.decrypt_fixed_width(ciphertext)?);
        Ok(minimal(&result))
    }

    /// Decrypt a raw RSA representative, retaining exactly the modulus byte width.
    pub fn decrypt_fixed_width(&self, ciphertext: &[u8]) -> Result<Vec<u8>, SecurityError> {
        self.private_operation(ciphertext)
    }

    /// Sign a raw representative, retaining exactly the modulus byte width.
    pub fn sign_fixed_width(&self, digest: &[u8]) -> Result<Vec<u8>, SecurityError> {
        self.private_operation(digest)
    }

    /// Sign a raw representative with the legacy minimal encoding.
    pub fn sign(&self, digest: &[u8]) -> Vec<u8> {
        minimal(
            &self
                .sign_fixed_width(digest)
                .expect("raw RSA signing failed"),
        )
    }

    fn private_operation(&self, input: &[u8]) -> Result<Vec<u8>, SecurityError> {
        if input.is_empty() || input.len() > self.width {
            return Err(SecurityError::InvalidInputLength);
        }
        let precision = self.params.bits_precision();
        let modulus = self.params.modulus().as_ref();
        let value = BoxedUint::from_be_slice(input, precision)
            .map_err(|_| SecurityError::InvalidInputLength)?;
        if !bool::from(value.ct_lt(modulus)) {
            return Err(SecurityError::InvalidInputLength);
        }
        let value = BoxedMontyForm::new_with_arc(value, self.params.clone());
        let mut random = Zeroizing::new(vec![0; self.width]);
        let mask = 0xffu8 >> ((self.width * 8) as u32 - modulus.bits_vartime());
        for _ in 0..128 {
            crate::random::fill_secure(&mut random)?;
            random[0] &= mask;
            let factor = Zeroizing::new(BoxedUint::from_be_slice(&random, precision).unwrap());
            if !bool::from(factor.ct_lt(modulus)) {
                continue;
            }
            let factor = Zeroizing::new(BoxedMontyForm::new_with_arc(
                (*factor).clone(),
                self.params.clone(),
            ));
            let Some(inverse) = Option::from(factor.invert()) else {
                continue;
            };
            let inverse = Zeroizing::new(inverse);
            let public_factor = Zeroizing::new(factor.pow(&self.e));
            let blinded_value = Zeroizing::new(value.mul(&public_factor));
            let blinded_result = Zeroizing::new(blinded_value.pow(&self.d));
            let result = Zeroizing::new(blinded_result.mul(&inverse));
            let check = Zeroizing::new(result.pow(&self.e).retrieve());
            if !bool::from(check.ct_eq(&value.retrieve())) {
                return Err(SecurityError::ComputationError);
            }
            let bytes = Zeroizing::new(result.retrieve().to_be_bytes());
            return Ok(bytes[bytes.len() - self.width..].to_vec());
        }
        Err(SecurityError::RandomGenerationFailed)
    }
}

fn minimal(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[start..].to_vec()
}

impl RSAPublicKey {
    /// Encrypt a message with the public key
    pub fn encrypt(&self, message: &[u8]) -> Vec<u8> {
        let m = BigInt::from_bytes_be(message);
        let c = m.mod_exp(&self.e, &self.n);
        c.to_bytes_be()
    }

    /// Verify a signature with the public key
    pub fn verify(&self, digest: &[u8], signature: &[u8]) -> bool {
        let s = BigInt::from_bytes_be(signature);
        let m = s.mod_exp(&self.e, &self.n);
        let expected = BigInt::from_bytes_be(digest);
        m.cmp(&expected) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blinded_private_operation_matches_known_answer() {
        let public = RSAPublicKey {
            n: BigInt::from_u64(3233),
            e: BigInt::from_u64(17),
        };
        let key = RSAKeyPair::from_exponent(public, &BigInt::from_u64(2753));
        for _ in 0..32 {
            assert_eq!(key.decrypt_fixed_width(&[0x0a, 0xe6]).unwrap(), [0, 65]);
            assert_eq!(key.sign_fixed_width(&[65]).unwrap(), [0x02, 0x4c]);
        }
        assert_eq!(key.decrypt(&[0x0a, 0xe6]).unwrap(), [65]);
        assert_eq!(key.decrypt_fixed_width(&[0]).unwrap(), [0, 0]);
        assert_eq!(
            key.decrypt_fixed_width(&[0x0c, 0xa1]),
            Err(SecurityError::InvalidInputLength)
        );
        assert_eq!(
            key.decrypt_fixed_width(&[0, 0, 1]),
            Err(SecurityError::InvalidInputLength)
        );
        assert_eq!(
            key.decrypt_fixed_width(&[]),
            Err(SecurityError::InvalidInputLength)
        );
    }

    #[test]
    fn private_result_is_validated_before_release() {
        let public = RSAPublicKey {
            n: BigInt::from_u64(3233),
            e: BigInt::from_u64(17),
        };
        let key = RSAKeyPair::from_exponent(public, &BigInt::from_u64(2752));
        assert_eq!(
            key.decrypt_fixed_width(&[0x0a, 0xe6]),
            Err(SecurityError::ComputationError)
        );
    }
}
