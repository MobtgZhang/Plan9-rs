//! Elliptic Curve Cryptography (ECC)
//!
//! Implements elliptic curve operations and ECDSA signature scheme.
//!
//! Named-curve private operations use RustCrypto fixed-width implementations.
//! The generic `Point` arithmetic and legacy nonce helper are variable-time and
//! must not be used on secrets. The integration is not a side-channel audit.
//!
//! ## Supported Curves
//!
//! - **P-256 (secp256r1)**: NIST P-256 curve
//! - **P-384 (secp384r1)**: NIST P-384 curve
//! - **P-521 (secp521r1)**: NIST P-521 curve
//! - **secp256k1**: Bitcoin curve
//!
//! ## Usage
//!
//! ```no_run
//! use plan9_security::ecc::{Curve, EcdsaPrivateKey};
//!
//! let curve = Curve::secp256k1();
//! let private_key = EcdsaPrivateKey::generate(&curve);
//! let public_key = private_key.to_public_key();
//!
//! let message = b"Hello, World!";
//! let signature = private_key.sign(message);
//! assert!(public_key.verify(message, &signature));
//! ```

extern crate alloc;

use crate::bigint::BigInt;
use crate::SecurityError;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Curve types supported by this implementation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurveType {
    /// NIST P-256 (secp256r1)
    P256,
    /// NIST P-384 (secp384r1)
    P384,
    /// NIST P-521 (secp521r1)
    P521,
    /// secp256k1 (Bitcoin curve)
    Secp256k1,
}

/// Represents an elliptic curve
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Curve {
    /// Curve type
    pub curve_type: CurveType,
    /// Prime field modulus (p)
    pub p: BigInt,
    /// Curve coefficient a
    pub a: BigInt,
    /// Curve coefficient b
    pub b: BigInt,
    /// Generator point x coordinate
    pub gx: BigInt,
    /// Generator point y coordinate
    pub gy: BigInt,
    /// Order of the generator point
    pub n: BigInt,
    /// Cofactor
    pub h: BigInt,
    /// Bit length of the curve
    pub bits: usize,
}

impl Curve {
    /// Create P-256 (NIST P-256 / secp256r1) curve
    pub fn p256() -> Self {
        // P-256 curve parameters (NIST)
        // p = 2^256 - 2^224 + 2^192 + 2^96 - 1
        let p = BigInt::from_str(
            "115792089210356248762697446949407573530086143415290314195533631308867097853951",
            10,
        )
        .unwrap();

        let a = BigInt::from_str(
            "115792089210356248762697446949407573530086143415290314195533631308867097853948",
            10,
        )
        .unwrap();

        let b = BigInt::from_str(
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            16,
        )
        .unwrap();

        // Generator point
        let gx = BigInt::from_str(
            "48439561293906451759052585252797914202762949526041747995844080717082404635286",
            10,
        )
        .unwrap();

        let gy = BigInt::from_str(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            16,
        )
        .unwrap();

        let n = BigInt::from_str(
            "115792089210356248762697446949407573529996955224135760342422259061068512044369",
            10,
        )
        .unwrap();

        Self {
            curve_type: CurveType::P256,
            p,
            a,
            b,
            gx,
            gy,
            n,
            h: BigInt::one(),
            bits: 256,
        }
    }

    /// Create P-384 (NIST P-384 / secp384r1) curve
    pub fn p384() -> Self {
        let p = BigInt::from_str(
            "39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112319",
            10,
        )
        .unwrap();

        let a = p.sub(&BigInt::from_u32(3));

        let b = BigInt::from_str(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            16,
        )
        .unwrap();

        let gx = BigInt::from_str(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            16,
        )
        .unwrap();

        let gy = BigInt::from_str(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            16,
        )
        .unwrap();

        let n = BigInt::from_str(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            16,
        )
        .unwrap();

        Self {
            curve_type: CurveType::P384,
            p,
            a,
            b,
            gx,
            gy,
            n,
            h: BigInt::one(),
            bits: 384,
        }
    }

    /// Create P-521 (NIST P-521 / secp521r1) curve
    pub fn p521() -> Self {
        // p = 2^521 - 1
        let p = BigInt::one().shift_left(521).sub(&BigInt::one());

        let a = p.sub(&BigInt::from_u32(3));

        let b = BigInt::from_str(
            "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            16,
        )
        .unwrap();

        let gx = BigInt::from_str(
            "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
            16,
        )
        .unwrap();

        let gy = BigInt::from_str(
            "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            16,
        )
        .unwrap();

        let n = BigInt::from_str(
            "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            16,
        )
        .unwrap();

        Self {
            curve_type: CurveType::P521,
            p,
            a,
            b,
            gx,
            gy,
            n,
            h: BigInt::one(),
            bits: 521,
        }
    }

    /// Create secp256k1 (Bitcoin curve)
    pub fn secp256k1() -> Self {
        let p = BigInt::from_str(
            "115792089237316195423570985008687907853269984665640564039457584007908834671663",
            10,
        )
        .unwrap();

        let a = BigInt::zero();
        let b = BigInt::from_u32(7);

        let gx = BigInt::from_str(
            "55066263022277343669578718895168534326250603453777594175500187360389116729240",
            10,
        )
        .unwrap();

        let gy = BigInt::from_str(
            "32670510020758816978083085130507043184471273380659243275938904335757337482424",
            10,
        )
        .unwrap();

        let n = BigInt::from_str(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            16,
        )
        .unwrap();

        Self {
            curve_type: CurveType::Secp256k1,
            p,
            a,
            b,
            gx,
            gy,
            n,
            h: BigInt::one(),
            bits: 256,
        }
    }

    /// Get a point at infinity (identity element)
    pub fn infinity(&self) -> Point {
        Point {
            x: BigInt::zero(),
            y: BigInt::zero(),
            curve: self.clone(),
            infinity: true,
        }
    }

    /// Create a point from coordinates
    pub fn point(&self, x: &BigInt, y: &BigInt) -> Point {
        Point {
            x: x.clone(),
            y: y.clone(),
            curve: self.clone(),
            infinity: false,
        }
    }
}

/// A point on the elliptic curve
#[derive(Debug, Clone)]
pub struct Point {
    /// X coordinate
    pub x: BigInt,
    /// Y coordinate
    pub y: BigInt,
    /// Reference to the curve
    pub(crate) curve: Curve,
    /// Whether this is the point at infinity
    pub infinity: bool,
}

impl Point {
    /// Check if this is the point at infinity
    pub fn is_infinity(&self) -> bool {
        self.infinity
    }

    /// Negate this point
    pub fn negate(&self) -> Self {
        if self.infinity {
            return self.clone();
        }
        let neg_y = self.curve.p.sub(&self.y);
        Point {
            x: self.x.clone(),
            y: neg_y,
            curve: self.curve.clone(),
            infinity: false,
        }
    }

    /// Add this point to another point
    pub fn add(&self, other: &Point) -> Self {
        if self.infinity {
            return other.clone();
        }
        if other.infinity {
            return self.clone();
        }

        let p = &self.curve.p;

        // Check if points are equal (doubling case)
        if self.x.cmp_mag(&other.x) == core::cmp::Ordering::Equal {
            if self.y.cmp_mag(&other.y) == core::cmp::Ordering::Equal {
                // Same point - use doubling formula
                return self.double();
            }
            // Points are inverses - result is infinity
            return self.curve.infinity();
        }

        // Different points - use addition formula
        // λ = (y2 - y1) / (x2 - x1) mod p
        let dx = other.x.sub(&self.x).modulo(p);
        let dy = other.y.sub(&self.y).modulo(p);

        let lambda = dx.mod_inverse(p).unwrap().mod_mul(&dy, p);

        // x3 = λ² - x1 - x2 mod p
        let x3 = lambda.square().mod_sub(&self.x, p).mod_sub(&other.x, p);

        // y3 = λ(x1 - x3) - y1 mod p
        let y3 = lambda
            .mod_mul(&self.x.sub(&x3).modulo(p), p)
            .mod_sub(&self.y, p);

        Point {
            x: x3,
            y: y3,
            curve: self.curve.clone(),
            infinity: false,
        }
    }

    /// Double this point
    pub fn double(&self) -> Self {
        if self.infinity {
            return self.clone();
        }

        // Check if y is zero
        if self.y.is_zero() {
            return self.curve.infinity();
        }

        let p = &self.curve.p;

        // λ = (3x² + a) / (2y) mod p
        let x_sq = self.x.square();
        let numerator = x_sq
            .mod_mul(&BigInt::from_u32(3), p)
            .mod_add(&self.curve.a, p);
        let denominator = self.y.mod_mul(&BigInt::from_u32(2), p);

        let lambda = denominator.mod_inverse(p).unwrap().mod_mul(&numerator, p);

        // x3 = λ² - 2x mod p
        let x3 = lambda
            .square()
            .mod_sub(&self.x.mul(&BigInt::from_u32(2)), p);

        // y3 = λ(x - x3) - y mod p
        let y3 = lambda
            .mod_mul(&self.x.sub(&x3).modulo(p), p)
            .mod_sub(&self.y, p);

        Point {
            x: x3,
            y: y3,
            curve: self.curve.clone(),
            infinity: false,
        }
    }

    /// Multiply this point by a scalar
    pub fn mul(&self, scalar: &BigInt) -> Self {
        if self.infinity || scalar.is_zero() {
            return self.curve.infinity();
        }

        let mut result = self.curve.infinity();
        let mut addend = self.clone();
        let mut k = scalar.clone();

        while !k.is_zero() {
            // If the lowest bit of k is 1, add the current addend to result
            if k.is_odd() {
                result = result.add(&addend);
            }
            // Double the addend
            addend = addend.double();
            // Shift k right by 1 (divide by 2)
            k = k.shift_right(1);
        }

        result
    }

    /// Check if this point is on the curve
    pub fn is_on_curve(&self) -> bool {
        if self.infinity {
            return true;
        }

        let p = &self.curve.p;

        // y² = x³ + ax + b mod p
        let lhs = self.y.square().modulo(p);
        let rhs = self
            .x
            .cube()
            .mod_add(&self.curve.a.mod_mul(&self.x, p), p)
            .mod_add(&self.curve.b, p)
            .modulo(p);

        lhs.cmp_mag(&rhs) == core::cmp::Ordering::Equal
    }
}

// Add cube method to BigInt
impl BigInt {
    /// Compute self^3
    pub fn cube(&self) -> Self {
        self.square().mul(self)
    }
}

/// ECDSA Signature
#[derive(Debug, Clone)]
pub struct EcdsaSignature {
    /// R component
    pub r: BigInt,
    /// S component
    pub s: BigInt,
}

/// ECDSA Private Key
#[derive(Clone)]
pub struct EcdsaPrivateKey {
    secret: PrivateScalar,
    curve: Curve,
}

#[derive(Clone)]
enum PrivateScalar {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Secp256k1(k256::ecdsa::SigningKey),
}

impl CurveType {
    fn width(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    fn parameters(self) -> Curve {
        match self {
            Self::P256 => Curve::p256(),
            Self::P384 => Curve::p384(),
            Self::P521 => Curve::p521(),
            Self::Secp256k1 => Curve::secp256k1(),
        }
    }
}

impl PrivateScalar {
    fn import(curve: CurveType, bytes: &[u8]) -> Result<Self, SecurityError> {
        if bytes.len() != curve.width() {
            return Err(SecurityError::InvalidKeyLength);
        }
        match curve {
            CurveType::P256 => p256::ecdsa::SigningKey::from_slice(bytes).map(Self::P256),
            CurveType::P384 => p384::ecdsa::SigningKey::from_slice(bytes).map(Self::P384),
            CurveType::P521 => p521::ecdsa::SigningKey::from_slice(bytes).map(Self::P521),
            CurveType::Secp256k1 => k256::ecdsa::SigningKey::from_slice(bytes).map(Self::Secp256k1),
        }
        .map_err(|_| SecurityError::InvalidKeyLength)
    }
}

impl EcdsaPrivateKey {
    /// Generate a new random private key
    pub fn generate(curve: &Curve) -> Self {
        Self::try_generate(curve).expect("secure entropy is required for ECDSA key generation")
    }

    /// Generate a key or report that secure entropy is unavailable.
    pub fn try_generate(curve: &Curve) -> Result<Self, crate::SecurityError> {
        let name = curve.curve_type;
        if *curve != name.parameters() {
            return Err(SecurityError::NotSupported);
        }
        let mut bytes = Zeroizing::new(alloc::vec![0; name.width()]);
        loop {
            crate::random::fill_secure(&mut bytes)?;
            if name == CurveType::P521 {
                bytes[0] &= 1;
            }
            if let Ok(secret) = PrivateScalar::import(name, &bytes) {
                return Ok(Self {
                    secret,
                    curve: curve.clone(),
                });
            }
        }
    }

    /// Create a private key from a legacy integer. Use `from_secret_bytes` for
    /// fixed-width import; `BigInt` encoding depends on the scalar's length.
    pub fn from_scalar(scalar: BigInt, curve: Curve) -> Self {
        assert!(
            !scalar.is_negative() && curve == curve.curve_type.parameters(),
            "unsupported curve or scalar"
        );
        let bytes = Zeroizing::new(scalar.to_bytes_be());
        let mut fixed = Zeroizing::new(alloc::vec![0; curve.curve_type.width()]);
        let offset = fixed
            .len()
            .checked_sub(bytes.len())
            .expect("invalid ECDSA scalar width");
        fixed[offset..].copy_from_slice(&bytes);
        Self::from_secret_bytes(curve.curve_type, &fixed).expect("invalid ECDSA scalar")
    }

    /// Import a nonzero scalar in the exact byte width of the named curve.
    pub fn from_secret_bytes(curve: CurveType, bytes: &[u8]) -> Result<Self, SecurityError> {
        Ok(Self {
            secret: PrivateScalar::import(curve, bytes)?,
            curve: curve.parameters(),
        })
    }

    /// Get the corresponding public key.
    pub fn to_public_key(&self) -> EcdsaPublicKey {
        let bytes = match &self.secret {
            PrivateScalar::P256(key) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            PrivateScalar::P384(key) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            PrivateScalar::P521(key) => p521::ecdsa::VerifyingKey::from(key)
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            PrivateScalar::Secp256k1(key) => key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        let width = self.curve.curve_type.width();
        let x = BigInt::from_bytes_be(&bytes[1..1 + width]);
        let y = BigInt::from_bytes_be(&bytes[1 + width..]);
        EcdsaPublicKey {
            point: self.curve.point(&x, &y),
        }
    }

    /// Sign a SHA-256 message digest using the named curve backend.
    pub fn try_sign(&self, message: &[u8]) -> Result<EcdsaSignature, SecurityError> {
        use p256::ecdsa::signature::hazmat::{PrehashSigner, RandomizedPrehashSigner};
        let hash = crate::hash::sha256::hash(message);
        fn decode(
            result: Result<impl AsRef<[u8]>, p256::ecdsa::Error>,
        ) -> Result<EcdsaSignature, SecurityError> {
            let signature = result.map_err(|_| SecurityError::ComputationError)?;
            let (r, s) = signature.as_ref().split_at(signature.as_ref().len() / 2);
            Ok(EcdsaSignature {
                r: BigInt::from_bytes_be(r),
                s: BigInt::from_bytes_be(s),
            })
        }
        match &self.secret {
            PrivateScalar::P256(key) => decode(
                key.sign_prehash(&hash)
                    .map(|sig: p256::ecdsa::Signature| sig.to_bytes()),
            ),
            PrivateScalar::P384(key) => decode(
                key.sign_prehash(&hash)
                    .map(|sig: p384::ecdsa::Signature| sig.to_bytes()),
            ),
            PrivateScalar::Secp256k1(key) => decode(
                key.sign_prehash(&hash)
                    .map(|sig: k256::ecdsa::Signature| sig.to_bytes()),
            ),
            PrivateScalar::P521(key) => {
                let mut seed = Zeroizing::new([0; 32]);
                crate::random::fill_secure(&mut *seed)?;
                let mut rng = SigningRng(crate::random::Csprng::new(&seed));
                let mut padded = [0; 66];
                padded[34..].copy_from_slice(&hash);
                decode(
                    key.sign_prehash_with_rng(&mut rng, &padded)
                        .map(|sig: p521::ecdsa::Signature| sig.to_bytes()),
                )
            }
        }
    }

    /// Sign a message; use `try_sign` to handle entropy and computation failures.
    pub fn sign(&self, message: &[u8]) -> EcdsaSignature {
        self.try_sign(message).expect("ECDSA signing failed")
    }
}

struct SigningRng(crate::random::Csprng);

impl rand_core::CryptoRng for SigningRng {}

impl rand_core::RngCore for SigningRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// ECDSA Public Key
#[derive(Debug, Clone)]
pub struct EcdsaPublicKey {
    /// The point representing the public key
    pub point: Point,
}

fn valid_scalar(value: &BigInt, order: &BigInt) -> bool {
    !value.is_negative() && !value.is_zero() && value.cmp(order) < 0
}

fn bits_to_int(bytes: &[u8], bits: usize) -> BigInt {
    let prefix = &bytes[..bytes.len().min(bits.div_ceil(8))];
    BigInt::from_bytes_be(prefix).shift_right((prefix.len() * 8).saturating_sub(bits))
}

impl EcdsaPublicKey {
    /// Verify a signature
    pub fn verify(&self, message: &[u8], signature: &EcdsaSignature) -> bool {
        use crate::hash::sha256;

        let n = &self.point.curve.n;

        if !valid_scalar(&signature.r, n)
            || !valid_scalar(&signature.s, n)
            || self.point.infinity
            || !self.point.is_on_curve()
            || self.point.x.is_negative()
            || self.point.y.is_negative()
            || self.point.x.cmp(&self.point.curve.p) >= 0
            || self.point.y.cmp(&self.point.curve.p) >= 0
        {
            return false;
        }

        // Hash the message
        let hash = sha256::hash(message);
        let e = bits_to_int(&hash, n.bit_length());

        // w = s^(-1) mod n
        let w = match signature.s.mod_inverse(n) {
            Some(inv) => inv,
            None => return false,
        };

        // u1 = e * w mod n
        let u1 = e.mod_mul(&w, n);

        // u2 = r * w mod n
        let u2 = signature.r.mod_mul(&w, n);

        // P = u1 * G + u2 * Q
        let generator = self
            .point
            .curve
            .point(&self.point.curve.gx, &self.point.curve.gy);
        let p1 = generator.mul(&u1);
        let p2 = self.point.mul(&u2);
        let p = p1.add(&p2);

        // If P is infinity, signature is invalid
        if p.is_infinity() {
            return false;
        }

        // v = P.x mod n
        let v = p.x.modulo(n);

        // Signature is valid if v == r
        v.cmp_mag(&signature.r) == core::cmp::Ordering::Equal
    }
}

/// ECDH (Elliptic Curve Diffie-Hellman) key exchange
pub mod ecdh {
    use super::*;

    /// Generate a fixed-width ECDH shared secret; returns an empty vector for an invalid peer.
    pub fn compute_shared_secret(
        private_key: &EcdsaPrivateKey,
        peer_public_key: &EcdsaPublicKey,
    ) -> Vec<u8> {
        try_compute_shared_secret(private_key, peer_public_key).unwrap_or_default()
    }

    /// Derive the fixed-width ECDH x-coordinate after validating the peer.
    pub fn try_compute_shared_secret(
        private_key: &EcdsaPrivateKey,
        peer_public_key: &EcdsaPublicKey,
    ) -> Result<Vec<u8>, SecurityError> {
        let point = &peer_public_key.point;
        if private_key.curve != point.curve
            || point.infinity
            || point.x.is_negative()
            || point.y.is_negative()
        {
            return Err(SecurityError::InvalidKeyLength);
        }
        let width = private_key.curve.curve_type.width();
        let mut encoded = alloc::vec![0; 1 + 2 * width];
        encoded[0] = 4;
        for (slot, coordinate) in encoded[1..]
            .chunks_exact_mut(width)
            .zip([&point.x, &point.y])
        {
            let bytes = coordinate.to_bytes_be();
            let start = width
                .checked_sub(bytes.len())
                .ok_or(SecurityError::InvalidKeyLength)?;
            slot[start..].copy_from_slice(&bytes);
        }
        macro_rules! derive_secret {
            ($backend:ident, $key:ident) => {{
                let peer = $backend::PublicKey::from_sec1_bytes(&encoded)
                    .map_err(|_| SecurityError::InvalidKeyLength)?;
                $backend::ecdh::diffie_hellman($key.as_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec()
            }};
        }
        Ok(match &private_key.secret {
            PrivateScalar::P256(key) => derive_secret!(p256, key),
            PrivateScalar::P384(key) => derive_secret!(p384, key),
            PrivateScalar::P521(key) => derive_secret!(p521, key),
            PrivateScalar::Secp256k1(key) => derive_secret!(k256, key),
        })
    }
}

/// ECDSA with precomputed deterministic k (RFC 6979)
pub mod deterministic {
    use super::*;
    use crate::hmac::hmac_sha256;

    /// Legacy variable-time RFC 6979 helper. Do not call with production secrets.
    pub fn generate_k(
        message_hash: &[u8],
        private_key_scalar: &BigInt,
        order: &BigInt,
        nonce: Option<&[u8]>,
    ) -> BigInt {
        Nonces::new(message_hash, private_key_scalar, order, nonce).next()
    }

    pub(super) struct Nonces<'a> {
        key: [u8; 32],
        value: [u8; 32],
        order: &'a BigInt,
    }

    impl<'a> Nonces<'a> {
        pub(super) fn new(
            hash: &[u8],
            scalar: &BigInt,
            order: &'a BigInt,
            nonce: Option<&[u8]>,
        ) -> Self {
            assert!(valid_scalar(scalar, order), "invalid ECDSA private scalar");
            let bits = order.bit_length();
            let width = bits.div_ceil(8);
            let mut state = Self {
                key: [0; 32],
                value: [1; 32],
                order,
            };
            let mut input = Vec::from(state.value);
            input.push(0);
            for number in [scalar.clone(), bits_to_int(hash, bits).modulo(order)] {
                let bytes = number.to_bytes_be();
                input.resize(input.len() + width - bytes.len(), 0);
                input.extend_from_slice(&bytes);
            }
            input.extend_from_slice(nonce.unwrap_or_default());
            state.key = hmac_sha256(&state.key, &input);
            state.value = hmac_sha256(&state.key, &state.value);
            input[..32].copy_from_slice(&state.value);
            input[32] = 1;
            state.key = hmac_sha256(&state.key, &input);
            state.value = hmac_sha256(&state.key, &state.value);
            state
        }

        pub(super) fn next(&mut self) -> BigInt {
            let bits = self.order.bit_length();
            let width = bits.div_ceil(8);
            let mut candidate = Vec::with_capacity(width);
            loop {
                candidate.clear();
                while candidate.len() < width {
                    self.value = hmac_sha256(&self.key, &self.value);
                    let count = (width - candidate.len()).min(self.value.len());
                    candidate.extend_from_slice(&self.value[..count]);
                }
                let scalar = bits_to_int(&candidate, bits);
                let mut input = [0; 33];
                input[..32].copy_from_slice(&self.value);
                self.key = hmac_sha256(&self.key, &input);
                self.value = hmac_sha256(&self.key, &self.value);
                if valid_scalar(&scalar, self.order) {
                    return scalar;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_curve_creation() {
        let curve = Curve::secp256k1();
        assert_eq!(curve.bits, 256);
        assert!(curve.a.is_zero());
        assert_eq!(curve.b.to_u64(), 7);
    }

    #[test]
    fn test_point_on_curve() {
        let curve = Curve::secp256k1();
        let g = curve.point(&curve.gx, &curve.gy);
        assert!(g.is_on_curve());
    }

    #[test]
    fn test_point_doubling() {
        let curve = Curve::secp256k1();
        let g = curve.point(&curve.gx, &curve.gy);
        let _2g = g.double();
        // 2G should also be on the curve
        assert!(!_2g.is_infinity());
    }

    #[test]
    fn test_point_multiplication() {
        let curve = Curve::secp256k1();
        let g = curve.point(&curve.gx, &curve.gy);

        // 0 * G should be infinity
        let _0g = g.mul(&BigInt::zero());
        assert!(_0g.is_infinity());

        // 1 * G should be G
        let _1g = g.mul(&BigInt::one());
        assert_eq!(_1g.x.cmp_mag(&g.x), core::cmp::Ordering::Equal);
        assert_eq!(_1g.y.cmp_mag(&g.y), core::cmp::Ordering::Equal);
    }

    #[test]
    fn test_ecdsa_sign_verify() {
        let curve = Curve::secp256k1();
        let private_key = EcdsaPrivateKey::generate(&curve);
        let public_key = private_key.to_public_key();

        let message = b"Hello, World!";

        let signature = private_key.sign(message);
        assert!(public_key.verify(message, &signature));
    }

    #[test]
    fn standard_generators_have_the_correct_order() {
        for curve in [
            Curve::p256(),
            Curve::p384(),
            Curve::p521(),
            Curve::secp256k1(),
        ] {
            let generator = curve.point(&curve.gx, &curve.gy);
            assert!(generator.is_on_curve(), "{:?}", curve.curve_type);
            assert!(
                generator.mul(&curve.n).is_infinity(),
                "{:?}",
                curve.curve_type
            );
        }
    }

    #[test]
    fn rfc6979_p256_sha256_sample() {
        let parse = |hex| BigInt::from_str(hex, 16).unwrap();
        let curve = Curve::p256();
        let scalar = parse("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let hash = crate::hash::sha256::hash(b"sample");
        let nonce = deterministic::generate_k(&hash, &scalar, &curve.n, None);
        assert_eq!(
            nonce.cmp(&parse(
                "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60"
            )),
            0
        );
        let key = EcdsaPrivateKey::from_scalar(scalar, curve);
        let signature = key.sign(b"sample");
        assert_eq!(
            signature.r.cmp(&parse(
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
            )),
            0
        );
        assert_eq!(
            signature.s.cmp(&parse(
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
            )),
            0
        );
        assert!(key.to_public_key().verify(b"sample", &signature));
    }

    #[test]
    fn test_ecdsa_invalid_signature() {
        let curve = Curve::secp256k1();
        let private_key = EcdsaPrivateKey::generate(&curve);
        let public_key = private_key.to_public_key();

        let message = b"Hello, World!";
        let wrong_message = b"Hello, World?";
        let signature = private_key.sign(message);

        // Verification should fail for wrong message
        assert!(!public_key.verify(wrong_message, &signature));
    }

    #[test]
    fn named_curve_private_operations_and_peer_validation() {
        for name in [
            CurveType::P256,
            CurveType::P384,
            CurveType::P521,
            CurveType::Secp256k1,
        ] {
            let width = name.width();
            let curve = name.parameters();
            let mut bytes = alloc::vec![0; width];
            assert!(EcdsaPrivateKey::from_secret_bytes(name, &bytes).is_err());
            assert!(EcdsaPrivateKey::from_secret_bytes(name, &bytes[..width - 1]).is_err());
            bytes[width - 1] = 1;
            let alice = EcdsaPrivateKey::from_secret_bytes(name, &bytes).unwrap();
            bytes[width - 1] = 2;
            let bob = EcdsaPrivateKey::from_secret_bytes(name, &bytes).unwrap();
            let alice_public = alice.to_public_key();
            let bob_public = bob.to_public_key();
            assert_eq!(alice_public.point.x, curve.gx);
            assert_eq!(alice_public.point.y, curve.gy);
            let message = b"fixed-width private operation test";
            let signature = alice.try_sign(message).unwrap();
            assert!(alice_public.verify(message, &signature), "{name:?}");
            assert!(!bob_public.verify(message, &signature));
            let shared = ecdh::try_compute_shared_secret(&alice, &bob_public).unwrap();
            assert_eq!(shared.len(), width);
            assert_eq!(
                shared,
                ecdh::try_compute_shared_secret(&bob, &alice_public).unwrap()
            );
            assert_eq!(BigInt::from_bytes_be(&shared), bob_public.point.x);
            let invalid = EcdsaPublicKey {
                point: curve.point(&BigInt::zero(), &BigInt::zero()),
            };
            assert!(ecdh::try_compute_shared_secret(&alice, &invalid).is_err());
            let wrong_curve = if name == CurveType::P256 {
                Curve::secp256k1()
            } else {
                Curve::p256()
            };
            let wrong_peer = EcdsaPublicKey {
                point: wrong_curve.point(&wrong_curve.gx, &wrong_curve.gy),
            };
            assert!(ecdh::try_compute_shared_secret(&alice, &wrong_peer).is_err());
        }
    }
}
