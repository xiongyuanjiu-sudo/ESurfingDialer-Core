use std::collections::HashSet;

use crate::protocol::constants;

#[derive(Debug, Clone)]
pub struct DialerConfig {
    pub account_label: String,
    pub user: String,
    pub password: String,
    pub sms_code: String,
    pub portal_url: String,
    pub portal_auto_login: bool,
    pub portal_user: String,
    pub portal_password: String,
    pub portal_mac: String,
    pub user_agent: String,
    pub legacy_user_agent: String,
    pub captive_url: String,
    pub preferred_adapter: String,
    pub ssid_filter_enabled: bool,
    pub allowed_ssids: HashSet<String>,
    pub reauth_on_ip_change: bool,
    pub notifications_enabled: bool,
}

impl Default for DialerConfig {
    fn default() -> Self {
        Self {
            account_label: String::new(),
            user: String::new(),
            password: String::new(),
            sms_code: String::new(),
            portal_url: String::new(),
            portal_auto_login: false,
            portal_user: String::new(),
            portal_password: String::new(),
            portal_mac: String::new(),
            user_agent: constants::DEFAULT_USER_AGENT.to_string(),
            legacy_user_agent: constants::DEFAULT_LEGACY_USER_AGENT.to_string(),
            captive_url: constants::DEFAULT_CAPTIVE_URL.to_string(),
            preferred_adapter: String::new(),
            ssid_filter_enabled: false,
            allowed_ssids: HashSet::new(),
            reauth_on_ip_change: true,
            notifications_enabled: true,
        }
    }
}

impl DialerConfig {
    pub fn has_credentials(&self) -> bool {
        !self.user.trim().is_empty() && !self.password.is_empty()
    }

    pub fn effective_portal_user(&self) -> &str {
        if self.portal_user.trim().is_empty() {
            &self.user
        } else {
            &self.portal_user
        }
    }

    pub fn effective_portal_password(&self) -> &str {
        if self.portal_password.is_empty() {
            &self.password
        } else {
            &self.portal_password
        }
    }
}
