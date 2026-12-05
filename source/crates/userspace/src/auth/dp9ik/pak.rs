use super::{AesKey, SessionKey};
use crate::auth::AuthError;
use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{impl_modulus, U448};
use plan9_security::hash::sha256;
use plan9_security::hkdf::{hkdf, HashType};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, Zeroizing};

pub const PAK_PUBLIC_LEN: usize = 56;

impl_modulus!(Goldilocks, U448,
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
type Field = ConstMontyForm<Goldilocks, { U448::LIMBS }>;
const PRIME: U448 = *Goldilocks::MODULUS.as_ref();
const HALF: U448 = U448::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7fffffffffffffffffffffffffffffffffffffffffffffffffffffff");
const INV_SQRT: U448 = U448::from_be_hex("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffffffffffffffffffffffffffffffffffffffffffffffffffffff");
const BASE_X: Field = Field::new(&U448::from_be_hex("297ea0ea2692ff1b4faff46098453a6a26adf733245f065c3c59d0709cecfa96147eaaf3932d94c63d96c170033f4ba0c7f0de840aed939f"));
const BASE_Y: Field = Field::new(&U448::from_u64(19));
const D: Field = Field::new(&U448::from_u64(39081)).neg();
const TWO: Field = Field::new(&U448::from_u64(2));
const FOUR: Field = Field::new(&U448::from_u64(4));
const NONSQUARE: Field = Field::new(&U448::from_u64(7));

#[derive(Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
    t: Field,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ONE,
        t: Field::ZERO,
    };
    const BASE: Self = Self {
        x: BASE_X,
        y: BASE_Y,
        z: Field::ONE,
        t: BASE_X.mul(&BASE_Y),
    };

    fn add(self, other: Self) -> Self {
        let xx = self.x * other.x;
        let yy = self.y * other.y;
        let tt = D * self.t * other.t;
        let zz = self.z * other.z;
        let cross = (self.x + self.y) * (other.x + other.y) - xx - yy;
        let minus = zz - tt;
        let plus = zz + tt;
        let delta = yy - xx;
        Self {
            x: cross * minus,
            y: plus * delta,
            z: minus * plus,
            t: cross * delta,
        }
    }

    fn select(self, other: Self, choice: Choice) -> Self {
        Self {
            x: Field::conditional_select(&self.x, &other.x, choice),
            y: Field::conditional_select(&self.y, &other.y, choice),
            z: Field::conditional_select(&self.z, &other.z, choice),
            t: Field::conditional_select(&self.t, &other.t, choice),
        }
    }

    fn scale(self, scalar: &U448) -> Self {
        let mut point = Self::IDENTITY;
        for index in (0..448).rev() {
            point = point.add(point);
            point = point.select(point.add(self), scalar.bit(index).into());
        }
        point
    }

    fn elligator(input: Field) -> Self {
        let r = NONSQUARE * input.square();
        let denominator = (D * r + Field::ONE - D) * (D * r - r - D);
        let scale = Field::ONE - TWO * D;
        let numerator = (r + Field::ONE) * scale;
        let product = numerator * denominator;
        let inv = product.pow(&INV_SQRT);
        let square = (product * inv.square()).ct_eq(&Field::ONE) | product.ct_eq(&Field::ZERO);
        let other = NONSQUARE * input * (NONSQUARE * product).pow(&INV_SQRT);
        let factor = Field::conditional_select(&other, &inv, square);
        let sign = Field::conditional_select(&(-Field::ONE), &Field::ONE, square);
        let s = sign * numerator * factor;
        let t = -sign * numerator * (r - Field::ONE) * (scale * factor).square() - Field::ONE;
        let minus = Field::ONE - s.square();
        let plus = Field::ONE + s.square();
        Self {
            x: TWO * s * t,
            y: minus * plus,
            z: plus * t,
            t: TWO * s * minus,
        }
    }

    fn encode(self) -> [u8; PAK_PUBLIC_LEN] {
        let scale = Field::ONE - D;
        let root = (scale * (self.z + self.y) * (self.z - self.y)).pow(&INV_SQRT);
        let factor = scale * root;
        let root = canonical_sign(-TWO * factor * self.z, root);
        let encoded = factor * (root * (self.z * self.x - D * self.y * self.t) + self.y);
        canonical_sign(encoded, encoded).retrieve().to_be_bytes()
    }

    fn decode(bytes: &[u8; PAK_PUBLIC_LEN]) -> Result<Self, AuthError> {
        let value = U448::from_be_slice(bytes);
        if value > HALF {
            return Err(AuthError::InvalidFormat);
        }
        let s = Field::new(&value);
        let squared = s.square();
        let z = Field::ONE + squared;
        let u = z.square() - FOUR * D * squared;
        let product = u * squared;
        let inverse = product.pow(&INV_SQRT);
        if product != Field::ZERO && product * inverse.square() != Field::ONE {
            return Err(AuthError::InvalidFormat);
        }
        let inverse = canonical_sign(u * inverse, inverse);
        let w = inverse * s * (TWO - z)
            + Field::conditional_select(&Field::ZERO, &Field::ONE, s.ct_eq(&Field::ZERO));
        let x = TWO * s;
        Ok(Self {
            x,
            y: w * z,
            z,
            t: w * x,
        })
    }
}

fn canonical_sign(sign: Field, value: Field) -> Field {
    Field::conditional_select(&value, &(-value), sign.retrieve().ct_gt(&HALF))
}

pub struct Pak {
    scalar: Zeroizing<U448>,
    peer_mask: Zeroizing<[Field; 4]>,
    public: [u8; PAK_PUBLIC_LEN],
    client: bool,
}

impl Pak {
    pub fn start(user: &str, key: &AesKey, client: bool) -> Result<Self, AuthError> {
        let mut bytes = Zeroizing::new([0; PAK_PUBLIC_LEN]);
        loop {
            plan9_security::random::fill_secure(bytes.as_mut()).map_err(|_| AuthError::IoError)?;
            let scalar = U448::from_be_slice(bytes.as_ref());
            if scalar < PRIME && scalar != U448::ZERO {
                return Ok(Self::from_scalar(user, key, client, scalar));
            }
        }
    }

    fn from_scalar(user: &str, key: &AesKey, client: bool, scalar: U448) -> Self {
        let salt = sha256::hash(user.as_bytes());
        let hash = Zeroizing::new(hkdf(
            HashType::Sha256,
            Some(&salt),
            key,
            b"Plan 9 AuthPAK hash",
            2 * PAK_PUBLIC_LEN,
        ));
        let (client_mask, server_mask) = hash.split_at(PAK_PUBLIC_LEN);
        let client_mask = Point::elligator(Field::new(&U448::from_be_slice(client_mask)));
        let server_mask = Point::elligator(Field::new(&U448::from_be_slice(server_mask)));
        let (mask, peer) = if client {
            (client_mask, server_mask)
        } else {
            (server_mask, client_mask)
        };
        let public = Point::BASE.scale(&scalar).add(mask).encode();
        Self {
            scalar: Zeroizing::new(scalar),
            peer_mask: Zeroizing::new([-peer.x, peer.y, peer.z, -peer.t]),
            public,
            client,
        }
    }

    pub fn public(&self) -> &[u8; PAK_PUBLIC_LEN] {
        &self.public
    }

    pub fn finish(self, peer: &[u8; PAK_PUBLIC_LEN]) -> Result<Zeroizing<SessionKey>, AuthError> {
        let [x, y, z, t] = *self.peer_mask;
        let point = Point::decode(peer)?.add(Point { x, y, z, t });
        let mut shared = point.scale(&self.scalar).encode();
        if shared == [0; PAK_PUBLIC_LEN] {
            return Err(AuthError::AuthFailed);
        }
        let mut transcript = [0; 2 * PAK_PUBLIC_LEN];
        let (client, server) = if self.client {
            (&self.public, peer)
        } else {
            (peer, &self.public)
        };
        transcript[..PAK_PUBLIC_LEN].copy_from_slice(client);
        transcript[PAK_PUBLIC_LEN..].copy_from_slice(server);
        let salt = sha256::hash(&transcript);
        let key = Zeroizing::new(hkdf(
            HashType::Sha256,
            Some(&salt),
            &shared,
            b"Plan 9 AuthPAK key",
            32,
        ));
        shared.zeroize();
        Ok(Zeroizing::new(key.as_slice().try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authpak_matches_9front_drawterm_c() {
        let client = Pak::from_scalar("glenda", &[19; 16], true, U448::from_u64(3));
        let server = Pak::from_scalar("glenda", &[19; 16], false, U448::from_u64(5));
        let client_ref = U448::from_be_hex(concat!(
            "23b4b2f77a3b48dce54f57fbd793eb2f939443280144b0c5905b1c7d3",
            "a1eb16e7fb6b6bd8d7d3aa1f439fe31e59d10a9cfc80c55e44b29e4",
        ))
        .to_be_bytes();
        let server_ref = U448::from_be_hex(concat!(
            "0495ffea9ca291ceb780f91bbcc7fffeb236367d1dfd57a7f76f9bef4",
            "ba24bbdcd107a14ec6f594c10dfa7e5f046ee0e23034e279e289d0b",
        ))
        .to_be_bytes();
        let key_ref = crypto_bigint::U256::from_be_hex(
            "6f0a28f679276e49b768f87454d721795d57c322c3bd65c30d8344b8b696165b",
        )
        .to_be_bytes();
        assert_eq!(*client.public(), client_ref);
        assert_eq!(*server.public(), server_ref);
        assert_eq!(*client.finish(&server_ref).unwrap(), key_ref);
        assert_eq!(*server.finish(&client_ref).unwrap(), key_ref);
    }
}
