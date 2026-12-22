//! Shared link-layer health baseline for all downstream clients
//! (OpenWrt / Windows / Android mirror these semantics).
//!
//! Two incidents motivated this module:
//! 1. A stale DHCP lease leaves an interface with an IPv4 whose gateway no longer
//!    answers ARP. Every probe then fails with `Host is unreachable` / `timed out`,
//!    which used to be reported as a generic "portal login failed" on a busy retry
//!    loop. Clients should recognize link-level unreachability explicitly and back
//!    off instead of hammering the portal.
//! 2. A successful H3C portal login that is followed by open internet access leaves
//!    the client in `ExternalOnline` with `logged=false`. The status text must say
//!    the portal login succeeded rather than looking like an authentication failure.

/// Seconds a successful standalone-portal login may stay without any follow-up
/// progress (CCTP config or internet access) before the client clears the
/// `portal_logged` latch and retries the portal flow.
pub const PORTAL_LOGGED_RETRY_SECS: i64 = 120;

/// Returns true when an error string from the probe / portal / HTTP layer proves
/// the interface itself cannot reach its gateway (L2/L3 unreachable), as opposed
/// to an application-level captive-portal or authentication response.
///
/// Generic timeouts are intentionally NOT matched: a slow portal can time out too.
pub fn is_link_unreachable_error(err: &str) -> bool {
    const PATTERNS: [&str; 12] = [
        "host is unreachable",
        "network is unreachable",
        "no route to host",
        "address not available",
        "cannot assign requested address",
        "os error 113", // EHOSTUNREACH (Linux)
        "os error 101", // ENETUNREACH (Linux)
        "os error 99",  // EADDRNOTAVAIL (Linux, stale bound source IP)
        "os error 51",  // ENETUNREACH (macOS/BSD)
        "os error 65",  // EHOSTUNREACH (macOS/BSD)
        "os error 10051", // WSAENETUNREACH (Windows)
        "os error 10065", // WSAEHOSTUNREACH (Windows)
    ];
    let lower = err.to_ascii_lowercase();
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// User-facing status text for `LinkUnreachable`.
pub fn link_unreachable_message(iface: &str, ipv4: &str) -> String {
    if ipv4.is_empty() {
        format!("接口 {iface} 无法到达网关（IP 可能已失效），请重新获取 DHCP 租约")
    } else {
        format!("接口 {iface} ({ipv4}) 无法到达网关（IP 可能已失效），请重新获取 DHCP 租约")
    }
}

/// Shared prefix for `ExternalOnline` status text. When the standalone H3C portal
/// login already succeeded and the upstream simply allows direct internet access,
/// say so explicitly instead of appearing unauthenticated.
pub fn external_online_prefix(portal_logged: bool) -> &'static str {
    if portal_logged {
        "网页 Portal 已登录，上游已放行直连"
    } else {
        "已连通公网"
    }
}

/// Full `ExternalOnline` status text. `remaining_sec = None` means the steady
/// "every 25s recheck" wording.
pub fn external_online_message(portal_logged: bool, remaining_sec: Option<u32>) -> String {
    let prefix = external_online_prefix(portal_logged);
    match remaining_sec {
        Some(rem) => format!("{prefix} · {rem}s 后巡检"),
        None => format!("{prefix} · 每 25s 巡检"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_link_unreachable_errors() {
        assert!(is_link_unreachable_error(
            "connect connect.rom.miui.com:80 failed: Host is unreachable (os error 113)"
        ));
        assert!(is_link_unreachable_error(
            "connect 172.17.18.2:9092 failed: Network is unreachable (os error 101)"
        ));
        assert!(is_link_unreachable_error(
            "bind source IP 100.2.4.231 failed: Address not available (os error 99)"
        ));
        assert!(is_link_unreachable_error("No route to host"));
        assert!(is_link_unreachable_error("Connection failed (os error 10065)"));
    }

    #[test]
    fn does_not_classify_application_errors_as_link_unreachable() {
        assert!(!is_link_unreachable_error(
            "connect 172.17.18.2:9092 failed: timed out"
        ));
        assert!(!is_link_unreachable_error("unexpected status: 503"));
        assert!(!is_link_unreachable_error("DNS resolve connect.rom.miui.com:80 failed"));
    }

    #[test]
    fn builds_portal_aware_external_online_text() {
        assert!(external_online_message(true, Some(15)).contains("Portal 已登录"));
        assert!(external_online_message(true, Some(15)).contains("15s 后巡检"));
        assert!(!external_online_message(false, Some(15)).contains("Portal"));
        assert!(external_online_message(true, None).contains("每 25s 巡检"));
    }

    #[test]
    fn builds_link_unreachable_message_with_and_without_ip() {
        assert!(link_unreachable_message("eth1", "100.2.4.231")
            .contains("接口 eth1 (100.2.4.231) 无法到达网关"));
        assert!(link_unreachable_message("eth1", "").contains("接口 eth1 无法到达网关"));
    }
}
