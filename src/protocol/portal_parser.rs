use std::collections::HashMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use regex::Regex;
use serde_json::Value;

use super::xml::{sanitize_diagnostic_field, unescape_xml_entities};

#[derive(Debug, Clone, Default)]
pub struct PortalConfig {
    pub auth_url: String,
    pub ticket_url: String,
    pub funcfg: HashMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct PortalLoginResult {
    pub error_number: String,
    pub portal_link: String,
    pub error_code: String,
    pub error_description: String,
}

pub fn parse_portal_config(raw: &str) -> PortalConfig {
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    static TICKET_RE: OnceLock<Regex> = OnceLock::new();
    static FUNCFG_RE: OnceLock<Regex> = OnceLock::new();
    static ITEM_RE: OnceLock<Regex> = OnceLock::new();
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();

    let auth_re = AUTH_RE
        .get_or_init(|| Regex::new(r"(?is)<auth-url>(.*?)</auth-url>").expect("auth regex"));
    let ticket_re = TICKET_RE
        .get_or_init(|| Regex::new(r"(?is)<ticket-url>(.*?)</ticket-url>").expect("ticket regex"));
    let funcfg_re = FUNCFG_RE
        .get_or_init(|| Regex::new(r"(?is)<funcfg[^>]*>(.*?)</funcfg>").expect("funcfg regex"));
    let item_re = ITEM_RE
        .get_or_init(|| Regex::new(r"(?is)<([A-Za-z0-9_-]+)\b([^>]*)>").expect("item regex"));
    let attr_re = ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)\b(enable|url)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("attr regex")
    });

    let auth_url = auth_re
        .captures(raw)
        .and_then(|c| c.get(1))
        .map(|m| clean_portal_value(m.as_str()))
        .unwrap_or_default();
    let ticket_url = ticket_re
        .captures(raw)
        .and_then(|c| c.get(1))
        .map(|m| clean_portal_value(m.as_str()))
        .unwrap_or_default();

    let mut funcfg = HashMap::new();
    if let Some(block) = funcfg_re.captures(raw).and_then(|c| c.get(1)) {
        for item in item_re.captures_iter(block.as_str()) {
            let tag = item.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let attrs_raw = item.get(2).map(|m| m.as_str()).unwrap_or("");
            let mut attrs = HashMap::new();
            for attr in attr_re.captures_iter(attrs_raw) {
                let key = attr
                    .get(1)
                    .map(|m| m.as_str().to_lowercase())
                    .unwrap_or_default();
                let val = attr
                    .get(2)
                    .or_else(|| attr.get(3))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                attrs.insert(key, val.to_string());
            }
            let url = attrs
                .get("url")
                .map(|s| clean_portal_value(s))
                .unwrap_or_default();
            if !tag.is_empty() && attrs.get("enable").map(String::as_str) == Some("1") && !url.is_empty()
            {
                funcfg.insert(tag.to_string(), url);
            }
        }
    }

    PortalConfig {
        auth_url,
        ticket_url,
        funcfg,
    }
}

pub fn clean_portal_value(value: &str) -> String {
    let unescaped = unescape_xml_entities(value);
    let mut out = unescaped.trim();
    if let Some(stripped) = out.strip_prefix("<![CDATA[") {
        out = stripped;
    }
    if let Some(stripped) = out.strip_suffix("]]>") {
        out = stripped;
    }
    out.trim().to_string()
}

pub fn parse_portal_hidden_fields(raw_html: &str) -> Vec<(String, String)> {
    static INPUT_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static INPUT_ATTR_RE: OnceLock<Regex> = OnceLock::new();

    let input_tag_re = INPUT_TAG_RE
        .get_or_init(|| Regex::new(r"(?is)<input\b[^>]*>").expect("input tag regex"));
    let input_attr_re = INPUT_ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
            .expect("input attr regex")
    });

    // Preserve insertion order while overwriting duplicate names.
    let mut values: Vec<(String, String)> = Vec::new();
    for tag in input_tag_re.find_iter(raw_html) {
        let mut attrs: HashMap<String, String> = HashMap::new();
        for cap in input_attr_re.captures_iter(tag.as_str()) {
            let key = cap
                .get(1)
                .map(|m| m.as_str().to_lowercase())
                .unwrap_or_default();
            let raw_val = cap
                .get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            attrs.insert(key, unescape_xml_entities(raw_val));
        }
        let name = attrs
            .get("name")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !name.is_empty() {
            let val = attrs.get("value").cloned().unwrap_or_default();
            if let Some(existing) = values.iter_mut().find(|(k, _)| k == &name) {
                existing.1 = val;
            } else {
                values.push((name, val));
            }
        }
    }
    values
}

pub fn decode_portal_response(data: &[u8]) -> Result<PortalLoginResult, String> {
    let mut encoded = String::from_utf8_lossy(data).trim().to_string();
    if encoded.is_empty() {
        return Err("empty portal login response".into());
    }
    let pad = (4 - encoded.len() % 4) % 4;
    if pad > 0 {
        encoded.push_str(&"=".repeat(pad));
    }

    let decoded_bytes = B64_STD
        .decode(&encoded)
        .or_else(|_| B64_URL.decode(encoded.trim_end_matches('=')))
        .map_err(|e| format!("invalid base64 portal response: {e}"))?;

    let decoded_str = String::from_utf8_lossy(&decoded_bytes);
    let unescaped = url_decode_form(&decoded_str);

    let obj: serde_json::Map<String, Value> = serde_json::from_str(&unescaped)
        .map_err(|e| format!("invalid portal login response JSON: {e}"))?;

    let error_number = json_string_field(&obj, "errorNumber");
    let portal_link = json_string_field(&obj, "portalLink");
    let error_code_key = json_string_field(&obj, "e_c");
    let error_desc_key = json_string_field(&obj, "e_d");

    let error_code = if !error_code_key.is_empty() {
        sanitize_diagnostic_field(&unescape_xml_entities(&json_string_field(
            &obj,
            &error_code_key,
        )))
    } else {
        String::new()
    };
    let error_description = if !error_desc_key.is_empty() {
        sanitize_diagnostic_field(&unescape_xml_entities(&json_string_field(
            &obj,
            &error_desc_key,
        )))
    } else {
        String::new()
    };

    Ok(PortalLoginResult {
        error_number,
        portal_link,
        error_code,
        error_description,
    })
}

fn json_string_field(obj: &serde_json::Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string().trim_matches('"').to_string(),
    }
}

pub fn url_decode_form(input: &str) -> String {
    // Matches Java URLDecoder.decode(s, "UTF-8"): '+' -> space, %XX -> byte.
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                    bytes.push((hi << 4) | lo);
                    i += 3;
                } else {
                    bytes.push(raw[i]);
                    i += 1;
                }
            }
            b => {
                bytes.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
