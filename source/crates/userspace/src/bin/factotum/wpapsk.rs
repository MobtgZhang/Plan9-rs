use pbkdf2::hmac::{Hmac, Mac};
use plan9_userspace::auth::p9sk1::decode_hex_key;
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

pub(super) type Pmk = Zeroizing<[u8; 32]>;

pub(super) fn master_key(passphrase: &str, essid: &str) -> Result<Pmk, &'static str> {
    if !(1..=32).contains(&essid.len()) {
        return Err("invalid WPA ESSID length");
    }
    if passphrase.len() == 64 {
        return decode_hex_key(passphrase).ok_or("invalid WPA PSK");
    }
    if !(8..=63).contains(&passphrase.len()) {
        return Err("invalid WPA passphrase length");
    }
    let mut key = Pmk::new([0; 32]);
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), essid.as_bytes(), 4096, key.as_mut());
    Ok(key)
}

pub(super) fn pairwise_key(pmk: &Pmk, challenge: &[u8; 76]) -> Zeroizing<[u8; 64]> {
    let (station, access_point) = (&challenge[..6], &challenge[6..12]);
    let (station_nonce, access_point_nonce) = (&challenge[12..44], &challenge[44..]);
    let mut base = Hmac::<Sha1>::new_from_slice(pmk.as_ref()).expect("HMAC accepts a 32-byte key");
    base.update(b"Pairwise key expansion\0");
    for (first, second) in [(station, access_point), (station_nonce, access_point_nonce)] {
        base.update(first.min(second));
        base.update(first.max(second));
    }
    let mut output = Zeroizing::new([0; 64]);
    for (counter, block) in output.chunks_mut(20).enumerate() {
        let mut mac = base.clone();
        mac.update(&[counter as u8]);
        let mut digest = mac.finalize().into_bytes();
        block.copy_from_slice(&digest[..block.len()]);
        digest.as_mut_slice().zeroize();
    }
    output
}
