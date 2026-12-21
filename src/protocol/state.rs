use std::collections::HashMap;

use chrono::{DateTime, FixedOffset, Utc};
use rand::Rng;
use uuid::Uuid;

use super::constants;

#[derive(Debug, Clone)]
pub struct DialerState {
    pub logged: bool,
    pub client_id: String,
    pub algo_id: String,
    pub mac: String,
    pub host_name: String,
    pub user_agent: String,

    pub ticket: String,
    pub user_ip: String,
    pub ac_ip: String,

    pub school_id: String,
    pub domain: String,
    pub area: String,

    pub ticket_url: String,
    pub auth_url: String,
    pub last_captive_redirect_url: String,

    extra_cfg_urls: HashMap<String, String>,
}

impl Default for DialerState {
    fn default() -> Self {
        Self {
            logged: false,
            client_id: String::new(),
            algo_id: constants::INITIAL_ALGO_ID.to_string(),
            mac: String::new(),
            host_name: String::new(),
            user_agent: constants::DEFAULT_USER_AGENT.to_string(),
            ticket: String::new(),
            user_ip: String::new(),
            ac_ip: String::new(),
            school_id: String::new(),
            domain: String::new(),
            area: String::new(),
            ticket_url: String::new(),
            auth_url: String::new(),
            last_captive_redirect_url: String::new(),
            extra_cfg_urls: HashMap::new(),
        }
    }
}

impl DialerState {
    pub fn set_extra_cfg_url(&mut self, key: String, value: String) {
        self.extra_cfg_urls.insert(key, value);
    }

    pub fn get_extra_cfg_url(&self, key: &str) -> &str {
        self.extra_cfg_urls.get(key).map(String::as_str).unwrap_or("")
    }

    #[allow(dead_code)]
    pub fn clear_extra_cfg_urls(&mut self) {
        self.extra_cfg_urls.clear();
    }

    pub fn init_random_identity(&mut self, default_user_agent: &str) {
        self.client_id = random_uuid_lower();
        self.algo_id = constants::INITIAL_ALGO_ID.to_string();
        self.mac = random_mac();
        self.host_name = random_host_name(10);
        self.user_agent = if default_user_agent.trim().is_empty() {
            constants::DEFAULT_USER_AGENT.to_string()
        } else {
            default_user_agent.to_string()
        };
    }

    pub fn rotate_client_id(&mut self) -> String {
        let next = random_uuid_lower();
        self.client_id = next.clone();
        next
    }
}

pub fn now_cst8_string() -> String {
    let cst8 = FixedOffset::east_opt(8 * 3600).expect("valid CST+8 offset");
    Utc::now()
        .with_timezone(&cst8)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

pub fn format_utc_string(instant: DateTime<Utc>) -> String {
    instant.format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn random_uuid_lower() -> String {
    Uuid::new_v4().to_string().to_lowercase()
}

pub fn random_mac() -> String {
    let mut rng = rand::thread_rng();
    let mut b = [0u8; 6];
    rng.fill(&mut b);
    b[0] &= 0xFE;
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

pub fn random_host_name(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}
