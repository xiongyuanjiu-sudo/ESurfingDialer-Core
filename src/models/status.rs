use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialerPhase {
    Stopped,
    WaitingNetwork,
    SsidSkipped,
    Probing,
    ExternalOnline,
    Authenticating,
    WaitingSms,
    Online,
    ErrorBackoff,
    LinkUnreachable,
}

impl DialerPhase {
    pub fn display_title(self) -> &'static str {
        match self {
            DialerPhase::Stopped => "已停止",
            DialerPhase::WaitingNetwork => "等待网络连接",
            DialerPhase::SsidSkipped => "非白名单 Wi-Fi",
            DialerPhase::Probing => "正在探测校园网",
            DialerPhase::ExternalOnline => "已联网（持续巡检）",
            DialerPhase::Authenticating => "正在认证",
            DialerPhase::WaitingSms => "等待输入短信验证码",
            DialerPhase::Online => "已认证 · 保活运行中",
            DialerPhase::ErrorBackoff => "认证失败 · 退避重试中",
            DialerPhase::LinkUnreachable => "接口不可达 · 等待网络恢复",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatRecord {
    pub seq: u32,
    pub timestamp_ms: i64,
    pub success: bool,
    pub latency_ms: u64,
    pub next_interval_sec: u32,
    pub trigger: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct DiagnosticProbeResult {
    pub running: bool,
    pub timestamp_ms: i64,
    pub dns_latency_ms: Option<u64>,
    pub gateway_latency_ms: Option<u64>,
    pub public_rtt_avg_ms: Option<u64>,
    pub public_rtt_jitter_ms: Option<u64>,
    pub captive_status_label: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct SessionMetadata {
    pub client_id_hash: String,
    pub algo_id: String,
    pub algorithm_name: String,
    pub dynamic_zsm: bool,
    pub user_ip: String,
    pub ac_ip: String,
    pub active_mac: String,
    pub keep_host: String,
    pub term_host: String,
    pub school_id: String,
    pub domain: String,
    pub area: String,
}

impl Default for SessionMetadata {
    fn default() -> Self {
        Self {
            client_id_hash: String::new(),
            algo_id: String::new(),
            algorithm_name: "未协商".to_string(),
            dynamic_zsm: false,
            user_ip: String::new(),
            ac_ip: String::new(),
            active_mac: String::new(),
            keep_host: String::new(),
            term_host: String::new(),
            school_id: String::new(),
            domain: String::new(),
            area: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DialerSnapshot {
    pub running: bool,
    pub phase: DialerPhase,
    pub detail_message: String,
    pub adapter_connected: bool,
    pub is_wifi: bool,
    pub adapter_name: String,
    pub adapter_description: String,
    pub ssid: Option<String>,
    pub ipv4: Option<String>,
    pub mac: Option<String>,
    pub gateway_ip: String,
    pub dns_servers: Vec<String>,
    pub link_speed_mbps: u64,
    pub signal_quality: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub secondary_connected: bool,
    pub diagnostic_probe: DiagnosticProbeResult,
    pub keep_interval_sec: u32,
    pub next_keep_remaining_sec: u32,
    pub keep_success_count: u32,
    pub last_keep_at_ms: i64,
    pub connected_since_ms: i64,
    pub retry_count: u32,
    pub active_account_label: String,
    pub session: SessionMetadata,
    pub pending_sms_verification: bool,
    pub heartbeat_history: Vec<HeartbeatRecord>,
    pub ip_renew_running: bool,
    pub ip_renew_message: String,
    pub ip_renew_at_ms: i64,
}

impl Default for DialerSnapshot {
    fn default() -> Self {
        Self {
            running: false,
            phase: DialerPhase::Stopped,
            detail_message: "服务未启动".to_string(),
            adapter_connected: false,
            is_wifi: false,
            adapter_name: String::new(),
            adapter_description: String::new(),
            ssid: None,
            ipv4: None,
            mac: None,
            gateway_ip: String::new(),
            dns_servers: Vec::new(),
            link_speed_mbps: 0,
            signal_quality: None,
            rssi_dbm: None,
            secondary_connected: false,
            diagnostic_probe: DiagnosticProbeResult::default(),
            keep_interval_sec: 0,
            next_keep_remaining_sec: 0,
            keep_success_count: 0,
            last_keep_at_ms: 0,
            connected_since_ms: 0,
            retry_count: 0,
            active_account_label: String::new(),
            session: SessionMetadata::default(),
            pending_sms_verification: false,
            heartbeat_history: Vec::new(),
            ip_renew_running: false,
            ip_renew_message: String::new(),
            ip_renew_at_ms: 0,
        }
    }
}
