pub mod constants;
pub mod ip_renew;
pub mod link_health;
pub mod portal_parser;
pub mod session;
pub mod state;
pub mod xml;

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine;
    use chrono::DateTime;

    use crate::crypto::create_cipher;

    use super::portal_parser::{
        decode_portal_response, parse_portal_config, parse_portal_hidden_fields,
    };
    use super::session::{normalize_native_payload, SessionManager};
    use super::state::DialerState;
    use super::xml::{extract_tag, summarize_login_failure};

    fn dynamic_module_fixture(aid: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"001");
        out.push(64);
        out.extend(std::iter::repeat_n(b'K', 64));
        let aid_bytes = aid.as_bytes();
        out.push(aid_bytes.len() as u8);
        out.extend_from_slice(aid_bytes);
        out.extend_from_slice(&[0x5d, 0, 0, 0, 1]);
        out.extend_from_slice(&[0xa8, 0x98, 0, 0]);
        out.push(0x00);
        out
    }

    #[test]
    fn normalize_native_payload_matches_reference() {
        let input = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<request>\n<local-time>ignored</local-time>\n</request>";
        let want = "<?xml version=\"1.0\" encoding=\"utf-8\"?><request>\n<local-time>2026-08-31 12:34:56</local-time>\n<sysinfo><sysname>Linux</sysname><machine>armv8l</machine><ifname>wlan0</ifname><gsm.network.type>Unknown</gsm.network.type><ro.build.version.sdk>23</ro.build.version.sdk></sysinfo></request>";
        let dt = DateTime::parse_from_rfc3339("2026-08-31T12:34:56Z")
            .unwrap()
            .to_utc();
        assert_eq!(want, normalize_native_payload(input, dt));
    }

    #[test]
    fn initialize_dynamic_module_parses_aid_and_encrypts() {
        let dynamic_aid = "B809531F-0007-4B5B-923B-4BD560398113";
        let mut state = DialerState::default();
        let mut session = SessionManager::new();
        session
            .initialize_dynamic_module(&dynamic_module_fixture(dynamic_aid), &mut state)
            .expect("dynamic init");

        assert!(session.is_initialized);
        assert_eq!(dynamic_aid, state.algo_id);

        let plain =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<request>\n<client-id>vector</client-id>\n</request>";
        let enc = session.encrypt(plain).expect("encrypt");
        let dec = create_cipher(dynamic_aid)
            .unwrap()
            .decrypt(&enc)
            .expect("decrypt");
        assert!(dec.contains("<sysinfo>"));
        assert!(dec.contains("<client-id>vector</client-id>"));
        assert!(!dec.contains("?>\n<request>"));
    }

    #[test]
    fn extract_tag_and_sanitized_login_summary() {
        let xml = "<response><error-code>300</error-code><error-message>Auth failed</error-message><secret>123456</secret></response>";
        assert_eq!("300", extract_tag(xml, "error-code"));
        assert_eq!("Auth failed", extract_tag(xml, "error-message"));
        let summary = summarize_login_failure(xml);
        assert!(summary.contains("error-code=300"));
        assert!(summary.contains("error-message=Auth failed"));
        assert!(summary.contains("sha256="));
        assert!(!summary.contains("123456"));
    }

    #[test]
    fn parse_portal_config_funcfg_attr_order_and_quotes() {
        let raw = r#"
            <!--
            <auth-url>https://auth.example</auth-url>
            <ticket-url>https://ticket.example</ticket-url>
            <funcfg>
              <QueryVerificateCodeStatus url="https://example/status" enable="1" />
              <QueryAuthCode enable='1' url='https://example/code' />
              <Disabled url="https://example/disabled" enable="0" />
            </funcfg>
            -->
        "#;
        let cfg = parse_portal_config(raw);
        assert_eq!("https://auth.example", cfg.auth_url);
        assert_eq!("https://ticket.example", cfg.ticket_url);
        assert_eq!(
            Some(&"https://example/status".to_string()),
            cfg.funcfg.get("QueryVerificateCodeStatus")
        );
        assert_eq!(
            Some(&"https://example/code".to_string()),
            cfg.funcfg.get("QueryAuthCode")
        );
        assert!(!cfg.funcfg.contains_key("Disabled"));
    }

    #[test]
    fn parse_h3c_portal_hidden_fields_and_response() {
        let html = r#"
            <form action="/portal/login.do">
              <input type="hidden" name="userip" value="10.1.2.3" />
              <input type="hidden" name="nasip" value="172.16.0.1" />
            </form>
        "#;
        let fields = parse_portal_hidden_fields(html);
        assert!(fields.contains(&("userip".to_string(), "10.1.2.3".to_string())));
        assert!(fields.contains(&("nasip".to_string(), "172.16.0.1".to_string())));

        let json_payload = r#"{"errorNumber":"1","portalLink":"http://portal.example","e_c":"code","e_d":"desc","code":"0","desc":"OK"}"#;
        let pct_encoded = url::form_urlencoded::byte_serialize(json_payload.as_bytes()).collect::<String>();
        let b64 = B64_STD.encode(pct_encoded.as_bytes());
        let res = decode_portal_response(b64.as_bytes()).expect("decode portal");
        assert_eq!("1", res.error_number);
        assert_eq!("http://portal.example", res.portal_link);
        assert_eq!("0", res.error_code);
        assert_eq!("OK", res.error_description);
    }

    #[test]
    fn dialer_state_client_id_rotation_and_identity() {
        let mut state = DialerState::default();
        state.init_random_identity(super::constants::DEFAULT_USER_AGENT);
        let first_id = state.client_id.clone();
        assert_eq!(36, first_id.len());
        assert_eq!(6, state.mac.split(':').count());
        assert_eq!(10, state.host_name.len());

        let second_id = state.rotate_client_id();
        assert_ne!(first_id, second_id);
        assert_eq!(second_id, state.client_id);
    }
}
