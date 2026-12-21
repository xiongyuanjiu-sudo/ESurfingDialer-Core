use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::crypto::utils::sha256_hex_lower;

use super::state::{now_cst8_string, DialerState};

pub fn build_ticket_payload(state: &DialerState) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<request>
    <user-agent>{}</user-agent>
    <client-id>{}</client-id>
    <local-time>{}</local-time>
    <host-name>{}</host-name>
    <ipv4>{}</ipv4>
    <ipv6></ipv6>
    <mac>{}</mac>
    <ostag>{}</ostag>
    <gwip>{}</gwip>
</request>"#,
        state.user_agent,
        state.client_id,
        now_cst8_string(),
        state.host_name,
        state.user_ip,
        state.mac,
        state.host_name,
        state.ac_ip,
    )
}

pub fn build_login_payload(state: &DialerState, user: &str, password: &str, sms_code: &str) -> String {
    let trimmed_sms = sms_code.trim();
    let verify = if trimmed_sms.is_empty() {
        String::new()
    } else {
        format!("<verify>{trimmed_sms}</verify>")
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<request>
    <user-agent>{}</user-agent>
    <client-id>{}</client-id>
    <ticket>{}</ticket>
    <local-time>{}</local-time>
    <userid>{}</userid>
    <passwd>{}</passwd>
    {}
</request>"#,
        state.user_agent,
        state.client_id,
        state.ticket,
        now_cst8_string(),
        user,
        password,
        verify,
    )
}

pub fn build_heartbeat_payload(state: &DialerState) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<request>
    <user-agent>{}</user-agent>
    <client-id>{}</client-id>
    <local-time>{}</local-time>
    <host-name>{}</host-name>
    <ipv4>{}</ipv4>
    <ticket>{}</ticket>
    <ipv6></ipv6>
    <mac>{}</mac>
    <ostag>{}</ostag>
</request>"#,
        state.user_agent,
        state.client_id,
        now_cst8_string(),
        state.host_name,
        state.user_ip,
        state.ticket,
        state.mac,
        state.host_name,
    )
}

pub fn build_term_payload(state: &DialerState) -> String {
    build_heartbeat_payload(state)
}

pub fn extract_between_tags<'a>(input: &'a str, start_tag: &str, end_tag: &str) -> &'a str {
    let Some(start) = input.find(start_tag) else {
        return "";
    };
    let content_start = start + start_tag.len();
    let Some(end_rel) = input[content_start..].find(end_tag) else {
        return "";
    };
    &input[content_start..content_start + end_rel]
}

/// Case-insensitive XML tag text extractor (supports optional namespace prefix and nested tags).
/// Note: Rust's `regex` crate does not support backreferences, so we match the opening tag
/// and then find the matching closing tag explicitly.
pub fn extract_tag(input: &str, tag: &str) -> String {
    static CDATA_RE: OnceLock<Regex> = OnceLock::new();
    static STRIP_TAGS_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();

    let escaped = regex::escape(tag);
    let open_pattern = format!(r"(?is)<(?:([A-Za-z0-9_-]+):)?{escaped}(?:\s[^>]*)?>");
    let Ok(open_re) = Regex::new(&open_pattern) else {
        return String::new();
    };
    let Some(open_match) = open_re.find(input) else {
        return String::new();
    };
    let after_open = open_match.end();
    let close_pattern = format!(r"(?i)</(?:[A-Za-z0-9_-]+:)?{escaped}>");
    let Ok(close_re) = Regex::new(&close_pattern) else {
        return String::new();
    };
    let Some(close_match) = close_re.find(&input[after_open..]) else {
        return String::new();
    };
    let inner_raw = &input[after_open..after_open + close_match.start()];

    let cdata_re = CDATA_RE
        .get_or_init(|| Regex::new(r"(?s)<!\[CDATA\[(.*?)]]>").expect("valid cdata regex"));
    let strip_re = STRIP_TAGS_RE.get_or_init(|| Regex::new(r"<[^>]+>").expect("valid tag regex"));
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"\s+").expect("valid ws regex"));

    let no_cdata = cdata_re.replace_all(inner_raw, "$1");
    let no_tags = strip_re.replace_all(&no_cdata, " ");
    let unescaped = unescape_xml_entities(&no_tags);
    ws_re.replace_all(unescaped.trim(), " ").into_owned()
}

pub fn summarize_login_failure(response: &str) -> String {
    const TAGS: [&str; 9] = [
        "error-code",
        "errorcode",
        "code",
        "result-code",
        "result",
        "message",
        "error-message",
        "description",
        "reason",
    ];
    let mut seen = HashSet::new();
    let mut fields = Vec::new();
    for tag in TAGS {
        let value = sanitize_diagnostic_field(&extract_tag(response, tag));
        if value.is_empty() {
            continue;
        }
        let entry = format!("{tag}={value}");
        if seen.insert(entry.clone()) {
            fields.push(entry);
        }
    }
    let bytes = response.as_bytes();
    let sha = sha256_hex_lower(bytes);
    if fields.is_empty() {
        format!(
            "login response missing keep-url: bytes={} sha256={sha}",
            bytes.len()
        )
    } else {
        format!(
            "login rejected: {}; bytes={} sha256={sha}",
            fields.join(", "),
            bytes.len()
        )
    }
}

pub fn sanitize_diagnostic_field(value: &str) -> String {
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"\s+").expect("valid ws regex"));
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|&ch| (ch as u32) >= 0x20 && (ch as u32) != 0x7F)
        .collect();
    let collapsed = ws_re.replace_all(&cleaned, " ");
    if collapsed.chars().count() > 160 {
        let truncated: String = collapsed.chars().take(160).collect();
        format!("{truncated}...")
    } else {
        collapsed.into_owned()
    }
}

pub fn unescape_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
}
