use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const WUYI_PORTAL_URL: &str = "http://172.17.18.2:9092/portal/";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountProfile {
    pub id: String,
    pub label: String,
    pub user: String,
    pub password: String,
    pub sms_code: String,
    pub portal_url: String,
    pub portal_auto_login: bool,
    pub portal_user: String,
    pub portal_password: String,
    pub portal_mac: String,
}

impl Default for AccountProfile {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            label: String::new(),
            user: String::new(),
            password: String::new(),
            sms_code: String::new(),
            portal_url: String::new(),
            portal_auto_login: false,
            portal_user: String::new(),
            portal_password: String::new(),
            portal_mac: String::new(),
        }
    }
}

impl AccountProfile {
    pub fn generic_preset() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            label: "天翼校园网".to_string(),
            portal_auto_login: false,
            portal_url: String::new(),
            ..Default::default()
        }
    }

    pub fn wuyi_university_preset() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            label: "五邑大学校园网".to_string(),
            portal_auto_login: true,
            portal_url: WUYI_PORTAL_URL.to_string(),
            ..Default::default()
        }
    }
}
