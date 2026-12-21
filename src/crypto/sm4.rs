use cipher::block_padding::NoPadding;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use sm4::Sm4;

use super::utils::{
    decode_hex, encode_hex_upper, pad_zero_then_pkcs5, pkcs5_unpad, trim_zero_suffix,
};
use super::CctpCipher;

const BLOCK_SIZE: usize = 16;

pub struct Sm4CbcCipher {
    key: [u8; 16],
    iv: [u8; 16],
}

impl Sm4CbcCipher {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }
}

impl CctpCipher for Sm4CbcCipher {
    fn algorithm_name(&self) -> &'static str {
        "SM4-CBC"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_then_pkcs5(text.as_bytes(), BLOCK_SIZE);
        let len = buf.len();
        cbc::Encryptor::<Sm4>::new(&self.key.into(), &self.iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 {
            return Err("invalid block size".into());
        }
        cbc::Decryptor::<Sm4>::new(&self.key.into(), &self.iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("SM4-CBC decrypt failed: {e}"))?;
        let unpadded = pkcs5_unpad(&buf, BLOCK_SIZE)?;
        Ok(String::from_utf8_lossy(trim_zero_suffix(unpadded)).into_owned())
    }
}

pub struct Sm4EcbCipher {
    key: [u8; 16],
}

impl Sm4EcbCipher {
    pub fn new(key: [u8; 16]) -> Self {
        Self { key }
    }
}

impl CctpCipher for Sm4EcbCipher {
    fn algorithm_name(&self) -> &'static str {
        "SM4-ECB"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_then_pkcs5(text.as_bytes(), BLOCK_SIZE);
        let len = buf.len();
        ecb::Encryptor::<Sm4>::new(&self.key.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        if buf.is_empty() || buf.len() % BLOCK_SIZE != 0 {
            return Err("invalid block size".into());
        }
        ecb::Decryptor::<Sm4>::new(&self.key.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("SM4-ECB decrypt failed: {e}"))?;
        let unpadded = pkcs5_unpad(&buf, BLOCK_SIZE)?;
        Ok(String::from_utf8_lossy(trim_zero_suffix(unpadded)).into_owned())
    }
}
