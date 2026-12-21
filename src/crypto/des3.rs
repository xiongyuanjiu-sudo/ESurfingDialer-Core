use cipher::block_padding::NoPadding;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use des::TdesEde3;

use super::utils::{decode_hex, encode_hex_upper, pad_zero_bytes, trim_zero_suffix};
use super::CctpCipher;

pub struct DesEdeCbcCipher {
    key1: [u8; 24],
    key2: [u8; 24],
    iv: [u8; 8],
}

impl DesEdeCbcCipher {
    pub fn new(key1: [u8; 24], key2: [u8; 24], iv: [u8; 8]) -> Self {
        Self { key1, key2, iv }
    }
}

impl CctpCipher for DesEdeCbcCipher {
    fn algorithm_name(&self) -> &'static str {
        "3DES-CBC"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_bytes(text.as_bytes(), 16);
        let len = buf.len();
        cbc::Encryptor::<TdesEde3>::new(&self.key1.into(), &self.iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        cbc::Encryptor::<TdesEde3>::new(&self.key2.into(), &self.iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        if buf.len() % 8 != 0 {
            return Err("invalid block size".into());
        }
        cbc::Decryptor::<TdesEde3>::new(&self.key2.into(), &self.iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("3DES-CBC decrypt step 1 failed: {e}"))?;
        cbc::Decryptor::<TdesEde3>::new(&self.key1.into(), &self.iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("3DES-CBC decrypt step 2 failed: {e}"))?;
        Ok(String::from_utf8_lossy(trim_zero_suffix(&buf)).into_owned())
    }
}

pub struct DesEdeEcbCipher {
    key1: [u8; 24],
    key2: [u8; 24],
}

impl DesEdeEcbCipher {
    pub fn new(key1: [u8; 24], key2: [u8; 24]) -> Self {
        Self { key1, key2 }
    }
}

impl CctpCipher for DesEdeEcbCipher {
    fn algorithm_name(&self) -> &'static str {
        "3DES-ECB"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_bytes(text.as_bytes(), 16);
        let len = buf.len();
        ecb::Encryptor::<TdesEde3>::new(&self.key1.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        ecb::Encryptor::<TdesEde3>::new(&self.key2.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        if buf.len() % 8 != 0 {
            return Err("invalid block size".into());
        }
        ecb::Decryptor::<TdesEde3>::new(&self.key2.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("3DES-ECB decrypt step 1 failed: {e}"))?;
        ecb::Decryptor::<TdesEde3>::new(&self.key1.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("3DES-ECB decrypt step 2 failed: {e}"))?;
        Ok(String::from_utf8_lossy(trim_zero_suffix(&buf)).into_owned())
    }
}
