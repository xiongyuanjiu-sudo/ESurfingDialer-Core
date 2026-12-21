pub const INITIAL_ALGO_ID: &str = "00000000-0000-0000-0000-000000000000";
pub const DEFAULT_USER_AGENT: &str = "CCTP/android64_vpn/2093";
pub const DEFAULT_LEGACY_USER_AGENT: &str = "CCTP/android64_vpn/2089";
pub const DEFAULT_CAPTIVE_URL: &str = "http://connect.rom.miui.com/generate_204";
pub const REQUEST_ACCEPT: &str =
    "text/html,text/xml,application/xhtml+xml,application/x-javascript,*/*";

pub const AUTH_KEY: &str = "Eshore!@#";
pub const PORTAL_START: &str = "<!--//config.campus.js.chinatelecom.com";
pub const PORTAL_END: &str = "//config.campus.js.chinatelecom.com-->";

pub const PORTAL_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
pub const PORTAL_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";

pub const NATIVE_SYSINFO: &str =
    "<sysinfo><sysname>Linux</sysname><machine>armv8l</machine><ifname>wlan0</ifname><gsm.network.type>Unknown</gsm.network.type><ro.build.version.sdk>23</ro.build.version.sdk></sysinfo>";

pub const MAX_REDIRECTS: usize = 5;
pub const HTTP_TIMEOUT_SECS: u64 = 10;
#[allow(dead_code)]
pub const SHUTDOWN_TERM_TIMEOUT_MS: u64 = 4_000;
pub const MAX_RESPONSE_BODY_BYTES: usize = 1 << 20; // 1 MiB
