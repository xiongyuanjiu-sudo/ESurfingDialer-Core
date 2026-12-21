use aes::Aes128;
use cipher::block_padding::NoPadding;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit};
use ecb::{Decryptor, Encryptor};

use super::utils::{decode_hex, encode_hex_upper, pad_zero_bytes, trim_zero_suffix};
use super::CctpCipher;

pub struct AesEcbCipher {
    key1: [u8; 16],
    key2: [u8; 16],
}

impl AesEcbCipher {
    pub fn new(key1: [u8; 16], key2: [u8; 16]) -> Self {
        Self { key1, key2 }
    }
}

impl CctpCipher for AesEcbCipher {
    fn algorithm_name(&self) -> &'static str {
        "AES-ECB"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_bytes(text.as_bytes(), 16);
        let len = buf.len();
        Encryptor::<Aes128>::new(&self.key1.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        Encryptor::<Aes128>::new(&self.key2.into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .expect("aligned block length");
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        if buf.len() % 16 != 0 {
            return Err("invalid block size".into());
        }
        Decryptor::<Aes128>::new(&self.key2.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("AES-ECB decrypt step 1 failed: {e}"))?;
        Decryptor::<Aes128>::new(&self.key1.into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|e| format!("AES-ECB decrypt step 2 failed: {e}"))?;
        Ok(String::from_utf8_lossy(trim_zero_suffix(&buf)).into_owned())
    }
}
