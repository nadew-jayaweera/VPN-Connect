use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use proptest::prelude::*;
use serde::Deserialize;
use uuid::Uuid;

use vpnc_core::link::{parse, serialize};
use vpnc_core::profile::{
    ProfileSpec, Protocol, Security, Transport, SS_ALLOWED_METHODS, VMESS_ALLOWED_SECURITIES,
};

#[derive(Debug, Deserialize)]
struct ValidFixture {
    id: String,
    link: String,
    expected: ProfileSpec,
}

#[derive(Debug, Deserialize)]
struct InvalidFixture {
    id: String,
    link: String,
    expected_code: String,
    expected_field: Option<String>,
}

#[test]
fn valid_fixtures_parse_to_snapshots() {
    let raw = include_str!("../../../tests/fixtures/links/valid.json");
    let cases: Vec<ValidFixture> = serde_json::from_str(raw).expect("valid JSON");
    assert!(cases.len() >= 24, "expected >= 6 fixtures per protocol");

    for case in cases {
        let parsed = parse(&case.link)
            .unwrap_or_else(|e| panic!("fixture {} failed: {:?} {:?}", case.id, e.code, e.params));
        assert_eq!(parsed, case.expected, "fixture {}", case.id);
    }
}

#[test]
fn invalid_fixtures_return_expected_code_and_field() {
    let raw = include_str!("../../../tests/fixtures/links/invalid.json");
    let cases: Vec<InvalidFixture> = serde_json::from_str(raw).expect("valid JSON");
    assert!(cases.len() >= 15);

    for case in cases {
        let err = parse(&case.link).expect_err(&format!(
            "invalid fixture {} unexpectedly succeeded",
            case.id
        ));
        assert_eq!(err.code.as_str(), case.expected_code, "fixture {}", case.id);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            case.expected_field.as_deref(),
            "fixture {}",
            case.id
        );
    }
}

#[test]
fn vmess_base64_alphabets_and_padding_parse_identically() {
    let json = r#"{"v":"2","ps":"Test+/Node","add":"vm.example.com","port":443,"id":"550e8400-e29b-41d4-a716-446655440099","aid":0,"scy":"auto","net":"ws","host":"cdn.vm.example.com","path":"/ws?a=1","tls":"tls","sni":"cdn.vm.example.com"}"#;

    let variants = [
        format!("vmess://{}", STANDARD.encode(json.as_bytes())),
        format!("vmess://{}", STANDARD_NO_PAD.encode(json.as_bytes())),
        format!("vmess://{}", URL_SAFE.encode(json.as_bytes())),
        format!("vmess://{}", URL_SAFE_NO_PAD.encode(json.as_bytes())),
    ];

    let first = parse(&variants[0]).unwrap();
    for v in &variants[1..] {
        assert_eq!(parse(v).unwrap(), first);
    }
}

#[test]
fn shadowsocks_legacy_and_sip002_parse_identically() {
    let sip002_b64 = format!(
        "ss://{}@ss.example.com:8388#My%20SS",
        URL_SAFE_NO_PAD.encode("aes-256-gcm:p@ssword123")
    );
    let sip002_pct = "ss://aes-256-gcm%3Ap%40ssword123@ss.example.com:8388#My%20SS";
    let legacy = format!(
        "ss://{}#My%20SS",
        STANDARD.encode("aes-256-gcm:p@ssword123@ss.example.com:8388")
    );

    let s1 = parse(&sip002_b64).unwrap();
    let s2 = parse(sip002_pct).unwrap();
    let s3 = parse(&legacy).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(s1, s3);
}

#[test]
fn error_debug_and_params_never_leak_canary_uuid_or_password() {
    let canary_uuid = "CANARY-UUID-SECRET-998877";
    let canary_pw = "CANARY-PASSWORD-SECRET-445566";

    let err_vless = parse(&format!("vless://{canary_uuid}@example.com:443")).unwrap_err();
    let dbg1 = format!("{err_vless:?}");
    assert!(!dbg1.contains(canary_uuid));
    assert!(!err_vless.params.values().any(|v| v.contains(canary_uuid)));

    let err_trojan = parse(&format!("trojan://{canary_pw}@example.com:0")).unwrap_err();
    let dbg2 = format!("{err_trojan:?}");
    assert!(!dbg2.contains(canary_pw));
    assert!(!err_trojan.params.values().any(|v| v.contains(canary_pw)));

    let err_ss = parse(&format!(
        "ss://{}@example.com:8388?plugin=obfs",
        URL_SAFE_NO_PAD.encode(format!("aes-128-gcm:{canary_pw}"))
    ))
    .unwrap_err();
    let dbg3 = format!("{err_ss:?}");
    assert!(!dbg3.contains(canary_pw));
    assert!(!err_ss.params.values().any(|v| v.contains(canary_pw)));
}

fn arb_name() -> impl Strategy<Value = String> {
    "[A-Za-z0-9 _\\-éÉ🇫🇷]{1,40}".prop_map(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            "node".to_string()
        } else {
            trimmed.chars().take(100).collect()
        }
    })
}

fn arb_host() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{3,10}\\.example\\.com",
        Just("2001:db8::1".to_string()),
        Just("192.0.2.1".to_string()),
    ]
}

fn arb_uuid() -> impl Strategy<Value = String> {
    any::<[u8; 16]>().prop_map(|bytes| Uuid::from_bytes(bytes).to_string())
}

fn arb_pbk() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{43}"
}

fn arb_sid() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "[0-9a-f]{2}",
        "[0-9a-f]{8}",
        "[0-9a-f]{16}",
    ]
}

fn arb_valid_spec() -> impl Strategy<Value = ProfileSpec> {
    let part1 = (
        prop_oneof![
            Just(Protocol::Vless),
            Just(Protocol::Vmess),
            Just(Protocol::Trojan),
            Just(Protocol::Shadowsocks),
        ],
        arb_name(),
        arb_host(),
        1u16..=65535u16,
        arb_uuid(),
        "[A-Za-z0-9!@#$_\\-]{4,24}",
        0..SS_ALLOWED_METHODS.len(),
        0..VMESS_ALLOWED_SECURITIES.len(),
    );
    let part2 = (
        prop_oneof![
            Just(Transport::Tcp),
            Just(Transport::Ws),
            Just(Transport::Grpc),
            Just(Transport::HttpUpgrade),
        ],
        prop_oneof![
            Just(Security::None),
            Just(Security::Tls),
            Just(Security::Reality),
        ],
        any::<bool>(),
        any::<bool>(),
        arb_pbk(),
        arb_sid(),
    );

    (part1, part2).prop_map(
        |(
            (protocol, name, host, port, uuid, pw, ss_idx, vmess_idx),
            (raw_transport, raw_security, use_flow, allow_insecure_raw, pbk, sid),
        )| {
            let transport = if protocol == Protocol::Shadowsocks {
                Transport::Tcp
            } else {
                raw_transport
            };
            let security = match protocol {
                Protocol::Shadowsocks => Security::None,
                Protocol::Vmess if raw_security == Security::Reality => Security::Tls,
                _ => raw_security,
            };

            let (user_id, password, ss_method, vmess_security) = match protocol {
                Protocol::Vless => (Some(uuid), None, None, None),
                Protocol::Vmess => (
                    Some(uuid),
                    None,
                    None,
                    Some(VMESS_ALLOWED_SECURITIES[vmess_idx].to_string()),
                ),
                Protocol::Trojan => (None, Some(pw), None, None),
                Protocol::Shadowsocks => (
                    None,
                    Some(pw),
                    Some(SS_ALLOWED_METHODS[ss_idx].to_string()),
                    None,
                ),
            };

            let flow = if protocol == Protocol::Vless
                && transport == Transport::Tcp
                && matches!(security, Security::Tls | Security::Reality)
                && use_flow
            {
                Some("xtls-rprx-vision".to_string())
            } else {
                None
            };

            let (transport_host, transport_path, grpc_service_name) = match transport {
                Transport::Tcp => (None, None, None),
                Transport::Ws | Transport::HttpUpgrade => (
                    Some("cdn.example.com".to_string()),
                    Some("/ws".to_string()),
                    None,
                ),
                Transport::Grpc => (None, None, Some("svc".to_string())),
            };

            let (sni, alpn, fingerprint, allow_insecure, reality_public_key, reality_short_id) =
                match security {
                    Security::None => (None, None, None, false, None, None),
                    Security::Tls => (
                        Some("sni.example.com".to_string()),
                        Some("h2".to_string()),
                        Some("chrome".to_string()),
                        if protocol == Protocol::Vmess {
                            false
                        } else {
                            allow_insecure_raw
                        },
                        None,
                        None,
                    ),
                    Security::Reality => (
                        Some("www.microsoft.com".to_string()),
                        None,
                        Some("chrome".to_string()),
                        false,
                        Some(pbk),
                        Some(sid),
                    ),
                };

            ProfileSpec {
                name,
                protocol,
                host,
                port,
                user_id,
                password,
                ss_method,
                vmess_security,
                flow,
                transport,
                transport_host,
                transport_path,
                grpc_service_name,
                security,
                sni,
                alpn,
                fingerprint,
                allow_insecure,
                reality_public_key,
                reality_short_id,
            }
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn prop_parse_serialize_roundtrip(spec in arb_valid_spec()) {
        let link = serialize(&spec);
        let parsed = parse(&link).expect("serialized valid spec must parse");
        prop_assert_eq!(parsed, spec);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10000))]
    #[test]
    fn prop_arbitrary_strings_never_panic(s in ".*") {
        let _ = parse(&s);
    }
}
