use zuc::zuc128::zuc128_xor_inplace;

use super::utils::{decode_hex, encode_hex_upper, pad_zero_bytes, trim_zero_suffix};
use super::CctpCipher;

pub struct ZucCipher {
    key: [u8; 16],
    iv: [u8; 16],
}

impl ZucCipher {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }
}

impl CctpCipher for ZucCipher {
    fn algorithm_name(&self) -> &'static str {
        "ZUC-128"
    }

    fn encrypt(&self, text: &str) -> String {
        let mut buf = pad_zero_bytes(text.as_bytes(), 4);
        let bit_len = buf.len() * 8;
        zuc128_xor_inplace(&self.key, &self.iv, &mut buf, bit_len);
        encode_hex_upper(&buf)
    }

    fn decrypt(&self, hex_text: &str) -> Result<String, String> {
        let mut buf = decode_hex(hex_text)?;
        let bit_len = buf.len() * 8;
        zuc128_xor_inplace(&self.key, &self.iv, &mut buf, bit_len);
        Ok(String::from_utf8_lossy(trim_zero_suffix(&buf)).into_owned())
    }
}
