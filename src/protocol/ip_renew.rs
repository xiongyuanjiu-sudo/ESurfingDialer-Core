//! Shared "change public IP" (DHCP release + re-discover) baseline for all
//! downstream clients (OpenWrt / Windows / Android mirror these semantics).
//!
//! On a campus network the DHCP server hands out addresses per MAC/Client-ID.
//! A plain renew (udhcpc SIGUSR1 / `ipconfig /renew`) usually returns the same
//! lease; only releasing the lease and re-discovering (`ubus down/up`,
//! `IpReleaseAddress` + `IpRenewAddress`, Wi-Fi disconnect/reconnect) can yield
//! a new address. Clients share the cooldown and user-facing wording below so
//! the behavior and messages stay consistent across platforms.

/// Minimum seconds between two consecutive "change IP" requests on one leg /
/// adapter. Campus BRAS/DHCP servers treat rapid lease churn as abnormal
/// (and multi-leg accounts can get kicked), so repeated clicks are rejected
/// until the cooldown expires.
pub const IP_RENEW_COOLDOWN_SECS: u64 = 30;

/// Result of comparing the IPv4 address before and after a DHCP re-acquire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpRenewOutcome {
    Changed { old: String, new: String },
    Unchanged { ip: String },
}

impl IpRenewOutcome {
    pub fn changed(&self) -> bool {
        matches!(self, IpRenewOutcome::Changed { .. })
    }

    /// User-facing Chinese summary shared by CLI / toast / log.
    pub fn message(&self) -> String {
        match self {
            IpRenewOutcome::Changed { old, new } => {
                if old.is_empty() {
                    format!("已重新获取 IP：{new}")
                } else {
                    format!("更换 IP 成功：{old} -> {new}")
                }
            }
            IpRenewOutcome::Unchanged { ip } => {
                if ip.is_empty() {
                    "已重新获取 DHCP 租约，但未拿到 IPv4，请稍后再试".to_string()
                } else {
                    format!("已重新获取 DHCP 租约，但 IP 未变化（{ip}），可稍后再试")
                }
            }
        }
    }
}

/// Classify a before/after IPv4 pair. Whitespace-only values are treated as empty.
/// An empty "before" with a non-empty "after" counts as changed (IP newly acquired).
pub fn classify_ip_renew(old: &str, new: &str) -> IpRenewOutcome {
    let old = old.trim();
    let new = new.trim();
    if !new.is_empty() && old != new {
        IpRenewOutcome::Changed {
            old: old.to_string(),
            new: new.to_string(),
        }
    } else {
        IpRenewOutcome::Unchanged {
            ip: if new.is_empty() { old.to_string() } else { new.to_string() },
        }
    }
}

/// Remaining cooldown seconds. `last_epoch_secs == 0` means "never renewed".
/// `now_epoch_secs == last_epoch_secs` is the same second (back-to-back clicks)
/// and still counts as full cooldown; only strictly earlier timestamps (the
/// wall clock moved backwards) disable the cooldown.
pub fn cooldown_remaining_secs(last_epoch_secs: i64, now_epoch_secs: i64) -> u64 {
    if last_epoch_secs <= 0 || now_epoch_secs < last_epoch_secs {
        return 0;
    }
    let elapsed = (now_epoch_secs - last_epoch_secs) as u64;
    IP_RENEW_COOLDOWN_SECS.saturating_sub(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_changed_and_unchanged() {
        let c = classify_ip_renew("100.2.42.69", "100.2.51.23");
        assert!(c.changed());
        assert_eq!(
            c,
            IpRenewOutcome::Changed {
                old: "100.2.42.69".into(),
                new: "100.2.51.23".into()
            }
        );
        assert_eq!(c.message(), "更换 IP 成功：100.2.42.69 -> 100.2.51.23");

        let u = classify_ip_renew("100.2.42.69", "100.2.42.69");
        assert!(!u.changed());
        assert!(u.message().contains("IP 未变化（100.2.42.69）"));
    }

    #[test]
    fn handles_empty_before_or_after() {
        let c = classify_ip_renew("", "100.2.51.23");
        assert_eq!(c.message(), "已重新获取 IP：100.2.51.23");
        let u = classify_ip_renew("", "");
        assert!(!u.changed());
        assert!(u.message().contains("未拿到 IPv4"));
        let same_empty_new = classify_ip_renew("100.2.42.69", "  ");
        assert_eq!(
            same_empty_new,
            IpRenewOutcome::Unchanged {
                ip: "100.2.42.69".into()
            }
        );
    }

    #[test]
    fn cooldown_remaining_tracks_window() {
        assert_eq!(cooldown_remaining_secs(0, 1_000), 0);
        assert_eq!(cooldown_remaining_secs(1_000, 1_010), 20);
        assert_eq!(cooldown_remaining_secs(1_000, 1_030), 0);
        assert_eq!(cooldown_remaining_secs(1_000, 1_500), 0);
        // same second (back-to-back click) still inside cooldown
        assert_eq!(cooldown_remaining_secs(1_000, 1_000), 30);
        // clock moved backwards → no cooldown
        assert_eq!(cooldown_remaining_secs(1_000, 900), 0);
    }
}
