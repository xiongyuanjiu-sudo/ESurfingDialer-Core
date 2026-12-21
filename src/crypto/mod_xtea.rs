use super::utils::{decode_hex, encode_hex_upper, pad_zero_bytes, trim_zero_suffix};
use super::CctpCipher;

const ROUNDS: u32 = 32;
const DELTA: u32 = 0x9E37_79B9;

#[inline]
fn encrypt_block(mut v0: u32, mut v1: u32, key: &[u32; 4]) -> (u32, u32) {
    let mut sum: u32 = 0;
    for _ in 0..ROUNDS {
        v0 = v0.wrapping_add(
            (v1 ^ sum)
                .wrapping_add(key[(sum & 3) as usize])
                .wrapping_add((v1 << 4) ^ (v1 >> 5)),
        );
        sum = sum.wrapping_add(DELTA);
        v1 = v1.wrapping_add(
            key[((sum >> 11) & 3) as usize]
                .wrapping_add(v0 ^ sum)
                .wrapping_add((v0 << 4) ^ (v0 >> 5)),
        );
    }
    (v0, v1)
}

#[inline]
fn decrypt_block(mut v0: u32, mut v1: u32, key: &[u32; 4]) -> (u32, u32) {
    let mut sum: u32 = ROUNDS.wrapping_mul(DELTA);
    for _ in 0..ROUNDS {
        v1 = v1.wrapping_sub(
            key[((sum >> 11) & 3) as usize]
                .wrapping_add(v0 ^ sum)
                .wrapping_add((v0 << 4) ^ (v0 >> 5)),
        );
        sum = sum.wrapping_sub(DELTA);
        v0 = v0.wrapping_sub(
            (v1 ^ sum)
                .wrapping_add(key[(sum & 3) as usize])
                .wrapping_add((v1 << 4) ^ (v1 >> 5)),
        );
    }
    (v0, v1)
}

#[inline]
fn get_u32_be(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[inline]
fn set_u32_be(data: &mut [u8], offset: usize, value: u32) {
    let bytes = value.to_be_bytes();
    data[offset..offset + 4].copy_from_slice(&bytes);
}

pub struct ModXteaCipher {
    key1: [u32; 4],
    key2: [u32; 4],
    key3: [u32; 4],
}

impl ModXteaCipher {
    pub fn new(key1: [u32; 4], key2: [u32; 4], key3: [u32; 4]) -> Self {
        Self { key1, key2, key3 }
    }
}

impl CctpCipher for ModXteaCipher {
    fn algorithm_name(&self) -> &'static str {
        "ModXTEA"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut blocks = pad_zero_bytes(text.as_bytes(), 8);
        let mut i = 0;
        while i < blocks.len() {
            let v0 = get_u32_be(&blocks, i);
            let v1 = get_u32_be(&blocks, i + 4);
            let (a0, a1) = encrypt_block(v0, v1, &self.key1);
            let (b0, b1) = encrypt_block(a0, a1, &self.key2);
            let (c0, c1) = encrypt_block(b0, b1, &self.key3);
            set_u32_be(&mut blocks, i, c0);
            set_u32_be(&mut blocks, i + 4, c1);
            i += 8;
        }
        encode_hex_upper(&blocks)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut blocks = decode_hex(hex_text)?;
        if blocks.len() % 8 != 0 {
            return Err("invalid ciphertext length".into());
        }
        let mut i = 0;
        while i < blocks.len() {
            let v0 = get_u32_be(&blocks, i);
            let v1 = get_u32_be(&blocks, i + 4);
            let (a0, a1) = decrypt_block(v0, v1, &self.key3);
            let (b0, b1) = decrypt_block(a0, a1, &self.key2);
            let (c0, c1) = decrypt_block(b0, b1, &self.key1);
            set_u32_be(&mut blocks, i, c0);
            set_u32_be(&mut blocks, i + 4, c1);
            i += 8;
        }
        Ok(String::from_utf8_lossy(trim_zero_suffix(&blocks)).into_owned())
    }
}

pub struct ModXteaIvCipher {
    key1: [u32; 4],
    key2: [u32; 4],
    key3: [u32; 4],
    iv: [u32; 2],
}

impl ModXteaIvCipher {
    pub fn new(key1: [u32; 4], key2: [u32; 4], key3: [u32; 4], iv: [u32; 2]) -> Self {
        Self {
            key1,
            key2,
            key3,
            iv,
        }
    }
}

impl CctpCipher for ModXteaIvCipher {
    fn algorithm_name(&self) -> &'static str {
        "ModXTEA-IV"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut blocks = pad_zero_bytes(text.as_bytes(), 8);
        let mut prev0 = self.iv[0];
        let mut prev1 = self.iv[1];
        let mut i = 0;
        while i < blocks.len() {
            let v0 = get_u32_be(&blocks, i) ^ prev0;
            let v1 = get_u32_be(&blocks, i + 4) ^ prev1;
            // Note: ModXTEA-IV encrypts in reversed key order (key3 -> key2 -> key1).
            let (a0, a1) = encrypt_block(v0, v1, &self.key3);
            let (b0, b1) = encrypt_block(a0, a1, &self.key2);
            let (c0, c1) = encrypt_block(b0, b1, &self.key1);
            set_u32_be(&mut blocks, i, c0);
            set_u32_be(&mut blocks, i + 4, c1);
            prev0 = c0;
            prev1 = c1;
            i += 8;
        }
        encode_hex_upper(&blocks)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut blocks = decode_hex(hex_text)?;
        if blocks.len() % 8 != 0 {
            return Err("invalid ciphertext length".into());
        }
        let mut prev0 = self.iv[0];
        let mut prev1 = self.iv[1];
        let mut i = 0;
        while i < blocks.len() {
            let v0 = get_u32_be(&blocks, i);
            let v1 = get_u32_be(&blocks, i + 4);
            // Note: ModXTEA-IV decrypts in forward key order (key1 -> key2 -> key3).
            let (a0, a1) = decrypt_block(v0, v1, &self.key1);
            let (b0, b1) = decrypt_block(a0, a1, &self.key2);
            let (c0, c1) = decrypt_block(b0, b1, &self.key3);
            set_u32_be(&mut blocks, i, c0 ^ prev0);
            set_u32_be(&mut blocks, i + 4, c1 ^ prev1);
            prev0 = v0;
            prev1 = v1;
            i += 8;
        }
        Ok(String::from_utf8_lossy(trim_zero_suffix(&blocks)).into_owned())
    }
}
