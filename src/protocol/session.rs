use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;

use crate::crypto::{create_cipher, CctpCipher};

use super::constants;
use super::state::{format_utc_string, DialerState};

pub struct SessionManager {
    cipher: Option<Box<dyn CctpCipher>>,
    pub is_initialized: bool,
    pub is_dynamic: bool,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            cipher: None,
            is_initialized: false,
            is_dynamic: false,
        }
    }

    pub fn algorithm_name(&self) -> &'static str {
        self.cipher
            .as_deref()
            .map(CctpCipher::algorithm_name)
            .unwrap_or("未协商")
    }

    pub fn initialize(&mut self, zsm: &[u8], state: &mut DialerState) -> Result<(), String> {
        self.reset();
        let algo_id = parse_algo_id(zsm).ok_or_else(|| "invalid zsm data".to_string())?;
        let impl_cipher = create_cipher(&algo_id)?;
        state.algo_id = algo_id;
        self.cipher = Some(impl_cipher);
        self.is_dynamic = false;
        self.is_initialized = true;
        Ok(())
    }

    pub fn initialize_dynamic_module(
        &mut self,
        module: &[u8],
        state: &mut DialerState,
    ) -> Result<(), String> {
        self.reset();
        let aid = parse_dynamic_module(module)?;
        let impl_cipher = create_cipher(&aid)?;
        state.algo_id = aid;
        self.cipher = Some(impl_cipher);
        self.is_dynamic = true;
        self.is_initialized = true;
        Ok(())
    }

    pub fn restore(
        &mut self,
        algo_id: &str,
        dynamic: bool,
        state: &mut DialerState,
    ) -> Result<(), String> {
        self.reset();
        let impl_cipher = create_cipher(algo_id)?;
        state.algo_id = algo_id.to_string();
        self.cipher = Some(impl_cipher);
        self.is_dynamic = dynamic;
        self.is_initialized = true;
        Ok(())
    }

    pub fn reset(&mut self) {
        self.is_initialized = false;
        self.cipher = None;
        self.is_dynamic = false;
    }

    pub fn encrypt(&self, text: &str) -> Result<String, String> {
        self.encrypt_at(text, Utc::now())
    }

    pub fn encrypt_at(&self, text: &str, now_utc: DateTime<Utc>) -> Result<String, String> {
        let active = self
            .cipher
            .as_deref()
            .filter(|_| self.is_initialized)
            .ok_or_else(|| "session not initialized".to_string())?;
        if self.is_dynamic {
            let normalized = normalize_native_payload(text, now_utc);
            Ok(active.encrypt(&normalized))
        } else {
            Ok(active.encrypt(text))
        }
    }

    pub fn decrypt(&self, hex: &str) -> Result<String, String> {
        let active = self
            .cipher
            .as_deref()
            .filter(|_| self.is_initialized)
            .ok_or_else(|| "session not initialized".to_string())?;
        active.decrypt(hex)
    }
}

pub fn normalize_native_payload(text: &str, now_utc: DateTime<Utc>) -> String {
    static LOCAL_TIME_RE: OnceLock<Regex> = OnceLock::new();
    let re = LOCAL_TIME_RE
        .get_or_init(|| Regex::new(r"(?s)<local-time>.*?</local-time>").expect("valid regex"));

    let mut out = text.replacen("?>\n<request>", "?><request>", 1);
    let utc_time = format_utc_string(now_utc);
    let replacement = format!("<local-time>{utc_time}</local-time>");
    out = re.replace_all(&out, replacement.as_str()).into_owned();
    if out.contains("</request>") && !out.contains("<sysinfo>") {
        out = out.replacen(
            "</request>",
            &format!("{}</request>", constants::NATIVE_SYSINFO),
            1,
        );
    }
    out
}

pub fn parse_algo_id(zsm: &[u8]) -> Option<String> {
    if zsm.len() < 4 {
        return None;
    }
    let mut pos = 4usize;
    let key_len = zsm[3] as usize;
    if pos + key_len > zsm.len() {
        return None;
    }
    pos += key_len;
    if pos >= zsm.len() {
        return None;
    }
    let algo_len = zsm[pos] as usize;
    pos += 1;
    if pos + algo_len > zsm.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&zsm[pos..pos + algo_len]).into_owned())
}

pub fn parse_dynamic_module(module: &[u8]) -> Result<String, String> {
    if module.len() < 4 {
        return Err("invalid dynamic zsm module: short header".into());
    }
    let key_len = module[3] as usize;
    let aid_len_pos = 4 + key_len;
    if aid_len_pos >= module.len() {
        return Err("invalid dynamic zsm module: key length".into());
    }
    let aid_len = module[aid_len_pos] as usize;
    let aid_pos = aid_len_pos + 1;
    let meta_end = aid_pos + aid_len;
    if meta_end + 9 > module.len() {
        return Err("invalid dynamic zsm module: aid length".into());
    }
    let prop0 = module[meta_end];
    let packed = u32::from_le_bytes([
        module[meta_end + 5],
        module[meta_end + 6],
        module[meta_end + 7],
        module[meta_end + 8],
    ]);
    let variant = packed >> 28;
    let decoded_size = packed & 0x0FFF_FFFF;
    if prop0 >= 225 || decoded_size == 0 || decoded_size > 0x0800_0000 || variant > 3 {
        return Err(format!(
            "invalid dynamic zsm module: variant={variant} size={decoded_size}"
        ));
    }
    Ok(String::from_utf8_lossy(&module[aid_pos..aid_pos + aid_len]).into_owned())
}
