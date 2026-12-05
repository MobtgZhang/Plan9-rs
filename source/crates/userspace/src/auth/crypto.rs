use plan9_security::des::DesCipher;

pub type DesKey = [u8; 7];

pub fn passtokey(password: &[u8]) -> DesKey {
    let length = password.iter().take(27).position(|&byte| byte == 0)
        .unwrap_or(password.len().min(27));
    let mut buffer = [b' '; 28];
    buffer[..length].copy_from_slice(&password[..length]);
    buffer[length] = 0;
    let mut end = 8;
    loop {
        let block = &buffer[end - 8..end];
        let key = core::array::from_fn(|index| {
            (block[index] >> index).wrapping_add(block[index + 1] << (7 - index))
        });
        if end >= length {
            return key;
        }
        end = (end + 8).min(length);
        let mut next: [u8; 8] = buffer[end - 8..end].try_into().unwrap();
        encrypt(&key, &mut next);
        buffer[end - 8..end].copy_from_slice(&next);
    }
}

pub fn expand_key(key: &DesKey) -> [u8; 8] {
    let mut packed = [0; 8];
    packed[..7].copy_from_slice(key);
    let bits = u64::from_be_bytes(packed);
    core::array::from_fn(|index| {
        let byte = ((bits >> (56 - index * 7)) as u8) & 0xfe;
        byte | ((byte.count_ones() as u8 & 1) ^ 1)
    })
}

pub fn encrypt(key: &DesKey, data: &mut [u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let cipher = DesCipher::new(&expand_key(key));
    let last = data.len() - 8;
    for offset in (0..=last).step_by(7) {
        apply_block(&cipher, data, offset, DesCipher::encrypt_block);
    }
    if last % 7 != 0 {
        apply_block(&cipher, data, last, DesCipher::encrypt_block);
    }
    true
}

pub fn decrypt(key: &DesKey, data: &mut [u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let cipher = DesCipher::new(&expand_key(key));
    let last = data.len() - 8;
    if last % 7 != 0 {
        apply_block(&cipher, data, last, DesCipher::decrypt_block);
    }
    for block in (0..=last / 7).rev() {
        apply_block(&cipher, data, block * 7, DesCipher::decrypt_block);
    }
    true
}

fn apply_block(
    cipher: &DesCipher,
    data: &mut [u8],
    offset: usize,
    transform: fn(&DesCipher, &[u8; 8], &mut [u8; 8]),
) {
    let mut output = [0; 8];
    transform(cipher, data[offset..offset + 8].try_into().unwrap(), &mut output);
    data[offset..offset + 8].copy_from_slice(&output);
}
