use aes::Aes128;
use cbc::{Decryptor, Encryptor};
use cipher::block_padding::NoPadding;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};

use super::utils::{decode_hex, encode_hex_upper, trim_zero_suffix};
use super::CctpCipher;

const BLOCK_SIZE: usize = 16;

pub struct AesCbcCipher {
    key1: [u8; 16],
    key2: [u8; 16],
    iv: [u8; 16],
}

impl AesCbcCipher {
    pub fn new(key1: [u8; 16], key2: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key1, key2, iv }
    }
}

impl CctpCipher for AesCbcCipher {
    fn algorithm_name(&self) -> &'static str {
        "AES-CBC"
    }

    fn encrypt(&self, text: &str) -> String {
        let raw = text.as_bytes();
        let mut padded_len = raw.len();
        if padded_len % BLOCK_SIZE != 0 {
            padded_len += BLOCK_SIZE - (padded_len % BLOCK_SIZE);
        }
        let mut out = vec![0u8; 2 * BLOCK_SIZE + padded_len];
        out[..BLOCK_SIZE].copy_from_slice(&self.iv);
        out[BLOCK_SIZE..2 * BLOCK_SIZE].copy_from_slice(&self.iv);
        out[2 * BLOCK_SIZE..2 * BLOCK_SIZE + raw.len()].copy_from_slice(raw);

        Encryptor::<Aes128>::new(&self.key1.into(), &self.iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut out[2 * BLOCK_SIZE..], padded_len)
            .expect("aligned block length");

        let step2_len = BLOCK_SIZE + padded_len;
        Encryptor::<Aes128>::new(&self.key2.into(), &self.iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut out[BLOCK_SIZE..], step2_len)
            .expect("aligned block length");

        encode_hex_upper(&out)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let raw = decode_hex(hex_text)?;
        if raw.len() < 2 * BLOCK_SIZE || raw.len() % BLOCK_SIZE != 0 {
            return Err("ciphertext too short or invalid block size".into());
        }
        let mut buf = raw[BLOCK_SIZE..].to_vec();
        Decryptor::<Aes128>::new(&self.key2.into(), &self.iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("AES-CBC decrypt step 1 failed: {e}"))?;

        if buf.len() < BLOCK_SIZE {
            return Err("ciphertext too short".into());
        }
        let mut inner = buf[BLOCK_SIZE..].to_vec();
        Decryptor::<Aes128>::new(&self.key1.into(), &self.iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut inner)
            .map_err(|e| format!("AES-CBC decrypt step 2 failed: {e}"))?;

        let trimmed = trim_zero_suffix(&inner);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }
}
