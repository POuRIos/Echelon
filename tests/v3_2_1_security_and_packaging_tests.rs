use masque_lantern_studio::lantern::{
    resolve_and_validate_with_resolver, rewrite_http_url_for_pinned_proxy,
    validate_local_proxy_url, LanternClient,
};
use masque_lantern_studio::security::{ct_eq_hmac, hmac_sha256_hex, sha256_hex};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::ct_eq;
use masque_lantern_studio::win_native::{
    classify_open_process_error, classify_wait_and_exit, compute_proxy_restore_plan,
    is_process_outcome_unresolved, recover_network_state, restrict_and_verify_path_to_current_user,
    save_proxy_guard_detailed, verify_and_terminate_engine_process_with_timeout,
    verify_path_restricted_to_current_user, ProcessTerminationOutcome, ProxyGuardRecord,
    SystemProxySnapshot, ECHELON_PROXY_OVERRIDE,
};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn v3_2_1_fips_180_4_and_all_7_rfc_4231_crypto_vectors() {
    // Official FIPS 180-4 SHA-256 vectors + boundary lengths
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // Block padding boundary sizes (55, 56, 63, 64, 65 bytes)
    for len in [55usize, 56, 63, 64, 65] {
        let data = vec![b'x'; len];
        let d = sha256_hex(&data);
        assert_eq!(d.len(), 64);
    }

    // All 7 official RFC 4231 HMAC-SHA256 test cases
    assert_eq!(
        hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hmac_sha256_hex(&[0xaa; 20], &[0xdd; 50]),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
    let key4: Vec<u8> = (0x01u8..=0x19u8).collect();
    assert_eq!(
        hmac_sha256_hex(&key4, &[0xcd; 50]),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );
    assert_eq!(
        hmac_sha256_hex(&[0x0c; 20], b"Test With Truncation")[..32],
        *"a3b6167473100ee06e0c796c2955552b"
    );
    assert_eq!(
        hmac_sha256_hex(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    assert_eq!(
        hmac_sha256_hex(
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
        ),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );

    // Constant-time equality checks
    assert!(ct_eq_hmac(b"alpha-token", b"alpha-token"));
    assert!(!ct_eq_hmac(b"alpha-token", b"alpha-tokeN"));
    assert!(!ct_eq_hmac(b"short", b"much-longer-secret-value"));
    assert!(ct_eq(b"", b""));
    assert!(!ct_eq(b"a", b""));
}

#[test]
fn v3_2_1_real_windows_dacl_inspection_and_fail_closed_storage() {
    let dir = std::env::temp_dir().join(format!("echelon-dacl-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let st = AppStorage::with_dir(dir.clone());

    st.save_runtime_token("focus-secret-token").unwrap();
    st.try_append_audit("info", "security", "dacl check", Some(1), None)
        .unwrap();
    let snap = SystemProxySnapshot::default();
    save_proxy_guard_detailed(&dir, &snap, 0, "mihomo", "mihomo.exe", "local_only", 17890)
        .unwrap();

    #[cfg(windows)]
    {
        for rel in [
            "runtime.token",
            "audit_hmac.key",
            "audit_log.json",
            "vpn_runtime",
            "vpn_runtime/proxy_guard.json",
        ] {
            let p = dir.join(rel);
            assert!(p.exists(), "expected file/dir missing: {}", p.display());
            verify_path_restricted_to_current_user(&p).unwrap_or_else(|e| {
                panic!("DACL verification failed on {}: {e}", p.display())
            });
        }

        // Negative test: grant Everyone (S-1-1-0) access via icacls and assert verifier REJECTS it
        let bad_file = dir.join("world_readable.txt");
        std::fs::write(&bad_file, b"secret").unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&bad_file)
            .args(["/grant", "*S-1-1-0:(R)"])
            .status()
            .expect("run icacls");
        assert!(status.success());
        assert!(
            verify_path_restricted_to_current_user(&bad_file).is_err(),
            "verifier must reject file with Everyone ACE"
        );
        // Restricting & verifying again must succeed
        restrict_and_verify_path_to_current_user(&bad_file).unwrap();
        assert!(verify_path_restricted_to_current_user(&bad_file).is_ok());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v3_2_1_independent_proxy_field_recovery_preserves_user_edits() {
    let original = SystemProxySnapshot {
        proxy_enable: 0,
        proxy_server: String::new(),
        proxy_override: "orig.local".into(),
    };
    let rec = ProxyGuardRecord {
        schema_version: 3,
        pid: 0,
        snapshot: original.clone(),
        applied_proxy_enable: Some(1),
        applied_proxy_server: Some("127.0.0.1:17890".into()),
        applied_proxy_override: Some(ECHELON_PROXY_OVERRIDE.into()),
        engine_name: "mihomo".into(),
        exe_path: "mihomo.exe".into(),
        mode: "system_proxy".into(),
        listen_port: 17890,
        created_at_unix: 0,
    };

    // 1. All fields untouched since Echelon applied them -> restore all 3
    let untouched = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: "127.0.0.1:17890".into(),
        proxy_override: ECHELON_PROXY_OVERRIDE.into(),
    };
    let p1 = compute_proxy_restore_plan(&rec, &untouched);
    assert!(p1.restore_enable && p1.restore_server && p1.restore_override);
    assert!(!p1.user_modified_enable && !p1.user_modified_server && !p1.user_modified_override);

    // 2. User modified ONLY ProxyOverride -> restore enable & server, preserve override
    let mod_override = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: "127.0.0.1:17890".into(),
        proxy_override: "custom.bypass.local;<local>".into(),
    };
    let p2 = compute_proxy_restore_plan(&rec, &mod_override);
    assert!(p2.restore_enable && p2.restore_server);
    assert!(!p2.restore_override);
    assert!(p2.user_modified_override);

    // 3. User switched ProxyServer to their own proxy -> preserve server AND enable
    let mod_server = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: "10.0.0.50:8080".into(),
        proxy_override: ECHELON_PROXY_OVERRIDE.into(),
    };
    let p3 = compute_proxy_restore_plan(&rec, &mod_server);
    assert!(!p3.restore_server && p3.user_modified_server);
    assert!(!p3.restore_enable && p3.user_modified_enable);
    assert!(p3.restore_override);

    // 4. User disabled ProxyEnable during session (already matches snapshot=0) -> do not write enable, restore server/override
    let mod_enable = SystemProxySnapshot {
        proxy_enable: 0,
        proxy_server: "127.0.0.1:17890".into(),
        proxy_override: ECHELON_PROXY_OVERRIDE.into(),
    };
    let p4 = compute_proxy_restore_plan(&rec, &mod_enable);
    assert!(!p4.restore_enable && !p4.user_modified_enable);
    assert!(p4.restore_server && p4.restore_override);

    // 5. Legacy v2 guard without applied_proxy_override still detects user-modified override
    let legacy_v2 = ProxyGuardRecord {
        schema_version: 2,
        applied_proxy_enable: None,
        applied_proxy_override: None,
        ..rec
    };
    let p5 = compute_proxy_restore_plan(&legacy_v2, &mod_override);
    assert!(p5.user_modified_override && !p5.restore_override);
}

#[test]
fn v3_2_1_process_recovery_distinguishes_access_denied_not_found_and_timeout() {
    assert_eq!(
        classify_open_process_error(Some(87)),
        ProcessTerminationOutcome::ProcessNotFound
    );
    assert_eq!(
        classify_open_process_error(Some(1168)),
        ProcessTerminationOutcome::ProcessNotFound
    );
    assert_eq!(
        classify_open_process_error(Some(5)),
        ProcessTerminationOutcome::AccessDenied
    );
    assert_eq!(
        classify_open_process_error(Some(9999)),
        ProcessTerminationOutcome::OpenFailed
    );

    assert_eq!(
        classify_wait_and_exit(0, true, 0),
        ProcessTerminationOutcome::Terminated
    );
    assert_eq!(
        classify_wait_and_exit(0, true, 259),
        ProcessTerminationOutcome::TerminationUnverified
    );
    assert_eq!(
        classify_wait_and_exit(0, false, 0),
        ProcessTerminationOutcome::TerminationUnverified
    );
    assert_eq!(
        classify_wait_and_exit(0x0000_0102, false, 0),
        ProcessTerminationOutcome::TerminationTimedOut
    );
    assert_eq!(
        classify_wait_and_exit(0xFFFF_FFFF, false, 0),
        ProcessTerminationOutcome::TerminationUnverified
    );

    assert!(is_process_outcome_unresolved(&ProcessTerminationOutcome::AccessDenied));
    assert!(is_process_outcome_unresolved(&ProcessTerminationOutcome::TerminationTimedOut));
    assert!(is_process_outcome_unresolved(&ProcessTerminationOutcome::TerminationUnverified));
    assert!(!is_process_outcome_unresolved(&ProcessTerminationOutcome::ProcessNotFound));
    assert!(!is_process_outcome_unresolved(&ProcessTerminationOutcome::Terminated));

    #[cfg(windows)]
    {
        // PID 4 is Windows System process -> OpenProcess with PROCESS_TERMINATE returns ERROR_ACCESS_DENIED (5)
        let dir = std::env::temp_dir().join(format!("echelon-pid4-{}", uuid::Uuid::new_v4()));
        let rt_dir = dir.join("vpn_runtime");
        std::fs::create_dir_all(&rt_dir).unwrap();
        std::fs::write(rt_dir.join("config.yaml"), "active: true").unwrap();
        save_proxy_guard_detailed(
            &dir,
            &SystemProxySnapshot::default(),
            4,
            "mihomo",
            "mihomo.exe",
            "local_only",
            17890,
        )
        .unwrap();

        let rep = recover_network_state(&dir);
        assert_eq!(rep.pid_termination_outcome, ProcessTerminationOutcome::AccessDenied);
        assert!(rep.degraded);
        assert!(rep.recovery_unresolved);
        assert!(!rep.pid_terminated);
        // Guard AND runtime config MUST be preserved when process state is unresolved
        assert!(rt_dir.join("proxy_guard.json").is_file());
        assert!(rt_dir.join("config.yaml").is_file());
        assert_eq!(rep.stale_configs_removed, 0);

        // Non-existent PID returns ProcessNotFound (not AccessDenied)
        let (nf, _) = verify_and_terminate_engine_process_with_timeout(999_999, "mihomo", "", 100);
        assert_eq!(nf, ProcessTerminationOutcome::ProcessNotFound);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn v3_2_1_audit_hmac_anti_downgrade_and_keyring_protection() {
    let dir = std::env::temp_dir().join(format!("echelon-hmac-strict-{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());
    st.try_append_audit("info", "security", "first signed event", Some(1), None)
        .unwrap();
    let v1 = st.verify_audit_chain();
    assert!(v1.valid);
    assert_eq!(v1.hmac_verified_entries, 1);

    // 1. Corrupt key ring: try_append_audit MUST fail closed and MUST NOT overwrite invalid key
    let key_path = dir.join("audit_hmac.key");
    std::fs::write(&key_path, "CORRUPT_NOT_DPAPI_NOT_JSON").unwrap();
    let err = st.try_append_audit("info", "security", "should fail", Some(2), None);
    assert!(err.is_err());
    assert_eq!(
        std::fs::read_to_string(&key_path).unwrap(),
        "CORRUPT_NOT_DPAPI_NOT_JSON",
        "invalid audit_hmac.key must never be auto-replaced"
    );
    assert_eq!(st.load_audit_log().len(), 1, "no downgraded hash-only entry may be written");
    assert!(st.health_snapshot().audit_write_failures >= 1);
    assert!(!st.verify_audit_chain().valid);

    // 2. Replace key ring with a directory (inaccessible file) -> MUST fail closed
    let _ = std::fs::remove_file(&key_path);
    std::fs::create_dir_all(&key_path).unwrap();
    assert!(st.try_append_audit("info", "security", "dir key", Some(3), None).is_err());
    assert!(!st.verify_audit_chain().valid);
    let _ = std::fs::remove_dir_all(&key_path);

    // 3. Delete key ring while HMAC-authenticated history exists -> refuse auto-creating new key
    assert!(!key_path.exists());
    let err_missing = st.try_append_audit("info", "security", "missing key", Some(4), None);
    assert!(err_missing.is_err());
    assert!(!key_path.exists(), "must not auto-create key while HMAC history exists");

    // 4. Reject unsigned entry appended after HMAC-authenticated entry (downgrade detection)
    let d2 = std::env::temp_dir().join(format!("echelon-hmac-down-{}", uuid::Uuid::new_v4()));
    let st2 = AppStorage::with_dir(d2.clone());
    st2.try_append_audit("info", "security", "signed1", Some(1), None)
        .unwrap();
    let log_path = d2.join("audit_log.json");
    let mut entries: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(&log_path).unwrap()).unwrap();
    let prev_hash = entries[0]["entry_hash"].as_str().unwrap().to_string();
    let id = uuid::Uuid::new_v4().to_string();
    let ts = chrono::Utc::now().to_rfc3339();
    let payload = format!("{prev_hash}|{id}|{ts}|info|security|downgraded|1|");
    let entry_hash = sha256_hex(payload.as_bytes());
    entries.insert(
        0,
        serde_json::json!({
            "id": id,
            "timestamp": ts,
            "level": "info",
            "event_type": "security",
            "summary": "downgraded",
            "duration_ms": 1,
            "details": null,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "key_id": "",
            "hmac": ""
        }),
    );
    std::fs::write(&log_path, serde_json::to_string_pretty(&entries).unwrap()).unwrap();
    let down_res = st2.verify_audit_chain();
    assert!(!down_res.valid);
    assert!(
        down_res.reason.unwrap_or_default().contains("downgrade"),
        "expected HMAC security downgrade error"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&d2);
}

#[tokio::test]
async fn v3_2_1_fail_closed_dns_and_client_pinned_proxy_fetch() {
    let client = LanternClient::new();

    // 1. socks5h:// MUST be rejected (remote DNS bypasses pinning)
    assert!(validate_local_proxy_url("socks5h://127.0.0.1:1080").is_err());

    // 2. DNS timeout fails closed
    let r_timeout = resolve_and_validate_with_resolver(
        "https://slow.example.com/sub",
        Duration::from_millis(40),
        |_, _| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)])
        },
    )
    .await;
    assert!(r_timeout.is_err());

    // 3. DNS error fails closed
    let r_err = resolve_and_validate_with_resolver(
        "https://err.example.com/sub",
        Duration::from_secs(1),
        |_, _| async { Err("NXDOMAIN".into()) },
    )
    .await;
    assert!(r_err.is_err());

    // 4. Empty DNS result fails closed
    let r_empty = resolve_and_validate_with_resolver(
        "https://empty.example.com/sub",
        Duration::from_secs(1),
        |_, _| async { Ok(Vec::new()) },
    )
    .await;
    assert!(r_empty.is_err());

    // 5. HTTP proxy MUST fail closed for https://hostname (CONNECT leaks remote DNS)
    let r_http_https = client
        .fetch_single_external_sub_with_resolver(
            "https://example.com/sub",
            Some("http://127.0.0.1:17890"),
            |_, port| async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            },
        )
        .await;
    assert!(r_http_https.is_err());
    assert!(r_http_https.unwrap_err().contains("CONNECT"));

    // 6. HTTP proxy for http://hostname rewrites target to pinned numeric IP + Host header
    let parsed_http = reqwest::Url::parse("http://sub.example.com:8080/list").unwrap();
    let (rewritten, host_hdr) = rewrite_http_url_for_pinned_proxy(
        &parsed_http,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 8080),
    )
    .unwrap();
    assert_eq!(rewritten.host_str(), Some("93.184.216.34"));
    assert_eq!(host_hdr, "sub.example.com:8080");

    // 7. Proxy fetch with DNS failure MUST fail closed (never reaches proxy)
    let proxy_err = client
        .fetch_single_external_sub_with_resolver(
            "http://example.com/sub",
            Some("socks5://127.0.0.1:1"),
            |_, _| async { Err("DNS offline".into()) },
        )
        .await;
    assert!(proxy_err.is_err());
    assert!(proxy_err.unwrap_err().contains("DNS offline"));

    // 8. Real local mock SOCKS5 proxy proves client sends ATYP=0x01 (IPv4) and NOT ATYP=0x03 (domain)
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let observed_atyp = Arc::new(Mutex::new(None::<u8>));
    let observed_atyp_clone = observed_atyp.clone();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = socks_listener.accept().await {
            let mut greet = [0u8; 4];
            if sock.read_exact(&mut greet[..2]).await.is_ok() {
                let nmethods = greet[1] as usize;
                let mut methods = vec![0u8; nmethods];
                let _ = sock.read_exact(&mut methods).await;
                let _ = sock.write_all(&[0x05, 0x00]).await; // no-auth
                let mut hdr = [0u8; 4];
                if sock.read_exact(&mut hdr).await.is_ok() {
                    *observed_atyp_clone.lock().unwrap() = Some(hdr[3]);
                }
                // Reply with general failure so reqwest stops immediately after handshake check
                let _ = sock.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            }
        }
    });

    let _ = client
        .fetch_single_external_sub_with_resolver(
            "http://pinned-test.example/sub",
            Some(&format!("socks5://127.0.0.1:{socks_port}")),
            |_, port| async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            },
        )
        .await;
    assert_eq!(
        *observed_atyp.lock().unwrap(),
        Some(0x01),
        "SOCKS5 client must transmit pinned IPv4 (ATYP=0x01), never remote hostname (ATYP=0x03)"
    );
}

#[test]
fn v3_2_1_clean_install_upgrade_cleanup_and_webview2_pe_x64() {
    // Clean bootstrap creates fresh storage with zero errors
    let dir = std::env::temp_dir().join(format!("echelon-clean-{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());
    let s = st.load_settings();
    assert_eq!(s.port, 8787);
    assert!(st.verify_audit_chain().valid);

    // Upgrade from v3.2.0 legacy hash-only audit entry + unrelated user file preserved
    let unrelated = dir.join("user_notes.txt");
    std::fs::write(&unrelated, b"keep-me").unwrap();
    let legacy_log = serde_json::json!([{
        "id": "legacy-1",
        "timestamp": "2026-12-20T00:00:00Z",
        "level": "info",
        "event_type": "settings",
        "summary": "legacy event",
        "duration_ms": 1,
        "details": null,
        "prev_hash": "",
        "entry_hash": ""
    }]);
    std::fs::write(
        dir.join("audit_log.json"),
        serde_json::to_string_pretty(&legacy_log).unwrap(),
    )
    .unwrap();
    let up = st.verify_audit_chain();
    assert!(up.valid);
    assert_eq!(up.legacy_entries, 1);
    st.try_append_audit("info", "upgrade", "upgraded to v3.2.1", Some(1), None)
        .unwrap();
    let up2 = st.verify_audit_chain();
    assert!(up2.valid);
    assert_eq!(up2.legacy_entries, 1);
    assert_eq!(up2.hmac_verified_entries, 1);
    assert_eq!(std::fs::read_to_string(&unrelated).unwrap(), "keep-me");

    // Verify WebView2Loader.dll PE x64 header and LoadLibraryW if present on host Cargo cache
    #[cfg(windows)]
    if let Ok(home) = std::env::var("USERPROFILE") {
        let reg_src = std::path::PathBuf::from(home).join(".cargo").join("registry").join("src");
        if let Ok(entries) = std::fs::read_dir(&reg_src) {
            for ent in entries.flatten() {
                let candidate = ent
                    .path()
                    .join("webview2-com-sys-0.33.0")
                    .join("x64")
                    .join("WebView2Loader.dll");
                if candidate.is_file() {
                    let bytes = std::fs::read(&candidate).unwrap();
                    assert_eq!(&bytes[0..2], b"MZ");
                    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
                    assert_eq!(&bytes[pe_off..pe_off + 4], b"PE\0\0");
                    let machine = u16::from_le_bytes(bytes[pe_off + 4..pe_off + 6].try_into().unwrap());
                    assert_eq!(machine, 0x8664, "WebView2Loader.dll must be AMD64");

                    extern "system" {
                        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut core::ffi::c_void;
                        fn FreeLibrary(h_lib_module: *mut core::ffi::c_void) -> i32;
                    }
                    use std::os::windows::ffi::OsStrExt;
                    let wide: Vec<u16> = candidate
                        .as_os_str()
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let h = unsafe { LoadLibraryW(wide.as_ptr()) };
                    assert!(!h.is_null(), "LoadLibraryW failed for WebView2Loader.dll");
                    unsafe {
                        FreeLibrary(h);
                    }
                    break;
                }
            }
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
