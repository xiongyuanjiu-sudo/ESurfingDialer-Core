use md5::{Digest, Md5};
use sha2::Sha256;

pub fn pad_zero_bytes(raw: &[u8], block_size: usize) -> Vec<u8> {
    let mut len = raw.len();
    if block_size > 0 && len % block_size != 0 {
        len += block_size - (len % block_size);
    }
    let mut out = vec![0u8; len];
    out[..raw.len()].copy_from_slice(raw);
    out
}

pub fn pad_zero_then_pkcs5(raw: &[u8], block_size: usize) -> Vec<u8> {
    let mut zero_len = raw.len();
    if zero_len % block_size != 0 {
        zero_len += block_size - (zero_len % block_size);
    }
    let mut out = vec![0u8; zero_len + block_size];
    out[..raw.len()].copy_from_slice(raw);
    for b in &mut out[zero_len..] {
        *b = block_size as u8;
    }
    out
}

pub fn pkcs5_unpad(data: &[u8], block_size: usize) -> Result<&[u8], String> {
    if data.is_empty() || data.len() % block_size != 0 {
        return Err("invalid padding length".into());
    }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > block_size {
        return Err("invalid padding length".into());
    }
    for &b in &data[data.len() - pad_len..] {
        if b as usize != pad_len {
            return Err("invalid padding bytes".into());
        }
    }
    Ok(&data[..data.len() - pad_len])
}

pub fn trim_zero_suffix(data: &[u8]) -> &[u8] {
    let mut end = data.len();
    while end > 0 && data[end - 1] == 0 {
        end -= 1;
    }
    &data[..end]
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim();
    if clean.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", clean.len()));
    }
    hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))
}

pub fn encode_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(data)
}

pub fn encode_hex_lower(data: &[u8]) -> String {
    hex::encode(data)
}

pub fn md5_hex_lower(text: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    encode_hex_lower(&hasher.finalize())
}

pub fn md5_hex_upper(text: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    encode_hex_upper(&hasher.finalize())
}

pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    encode_hex_lower(&hasher.finalize())
}
