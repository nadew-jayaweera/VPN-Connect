use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use vpnc_core::audit::{AuditEvent, AuditRepo};
use vpnc_core::conn::manager::{ConnectionManager, ManagerOptions};
use vpnc_core::error::ErrorCode;
use vpnc_core::profile::{
    ImportSource, ProfileRepo, ProfileService, ProfileSpec, Protocol, Security, Transport,
};
use vpnc_core::session::{EndReason, SessionRepo};
use vpnc_core::settings::SettingsRepo;
use vpnc_core::store::{Store, DB_FILE_NAME};
use vpnc_core::{Clock, ConnectionMode, ConnectionState, IdGen, SystemClock, UuidGen};
use vpnc_testkit::{AlwaysOkVerifier, FakeBackend, ScriptedOutcome, ScriptedVerifier};

fn make_spec(name: &str, host: &str) -> ProfileSpec {
    ProfileSpec {
        name: name.to_string(),
        protocol: Protocol::Trojan,
        host: host.to_string(),
        port: 443,
        user_id: None,
        password: Some("pw-secret".into()),
        ss_method: None,
        vmess_security: None,
        flow: None,
        transport: Transport::Tcp,
        transport_host: None,
        transport_path: None,
        grpc_service_name: None,
        security: Security::Tls,
        sni: Some(host.to_string()),
        alpn: None,
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
    }
}

struct TestEnv {
    tmp: tempfile::TempDir,
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    id_gen: Arc<dyn IdGen>,
    p_a: String,
    p_b: String,
}

fn setup_env() -> TestEnv {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&tmp.path().join(DB_FILE_NAME)).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let id_gen: Arc<dyn IdGen> = Arc::new(UuidGen);
    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let p_a = repo
        .create(
            &make_spec("ProfileA", "a.example.com"),
            ImportSource::Manual,
        )
        .unwrap();
    let p_b = repo
        .create(
            &make_spec("ProfileB", "b.example.com"),
            ImportSource::Manual,
        )
        .unwrap();
    TestEnv {
        tmp,
        store,
        clock,
        id_gen,
        p_a: p_a.id,
        p_b: p_b.id,
    }
}

#[tokio::test]
async fn happy_path_connect_and_disconnect() {
    let TestEnv {
        tmp: _tmp,
        store,
        clock,
        id_gen,
        p_a,
        ..
    } = setup_env();
    let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
    let verifier = Arc::new(AlwaysOkVerifier);
    let mgr = ConnectionManager::spawn(
        Arc::clone(&store),
        backend.clone(),
        verifier,
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        ManagerOptions::default(),
    );

    let st = mgr.connect(&p_a, "req-1").await.unwrap();
    assert_eq!(st.state, ConnectionState::Connected);
    assert_eq!(st.profile_id.as_deref(), Some(p_a.as_str()));
    assert_eq!(backend.live_engines.load(Ordering::SeqCst), 1);

    // Settings last_profile_id and last_connected_at updated.
    let settings = SettingsRepo::new(&store, clock.as_ref());
    assert_eq!(settings.get("last_profile_id").unwrap(), p_a);
    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    assert!(repo.get(&p_a).unwrap().last_connected_at.is_some());

    // Active profile delete refused with BUSY.
    let del_err = ProfileService::delete(&repo, &p_a, &mgr).unwrap_err();
    assert_eq!(del_err.code, ErrorCode::Busy);

    let st2 = mgr.disconnect("req-2").await.unwrap();
    assert_eq!(st2.state, ConnectionState::Disconnected);
    assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);
    assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);

    let sessions = SessionRepo::new(&store, clock.as_ref(), id_gen.as_ref())
        .list_all()
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].verified_at.is_some());
    assert!(sessions[0].ended_at.is_some());
    assert_eq!(sessions[0].end_reason, Some(EndReason::User));

    let audits = AuditRepo::new(&store, clock.as_ref())
        .list(20, None)
        .unwrap();
    let events: Vec<AuditEvent> = audits.iter().rev().map(|a| a.event).collect();
    assert!(events.contains(&AuditEvent::ConnectRequested));
    assert!(events.contains(&AuditEvent::Connected));
    assert!(events.contains(&AuditEvent::DisconnectRequested));
    assert!(events.contains(&AuditEvent::Disconnected));

    mgr.shutdown().await.unwrap();
}

#[tokio::test]
async fn failure_injections_and_repair() {
    // 1. fail_start
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            ..
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_default_outcome(ScriptedOutcome {
            fail_start: Some(ErrorCode::EngineStartFailed),
            ..Default::default()
        });
        let mgr = ConnectionManager::spawn(
            store,
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            clock,
            id_gen,
            ManagerOptions::default(),
        );
        let err = mgr.connect(&p_a, "r1").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineStartFailed);
        assert_eq!(mgr.status().state, ConnectionState::Failed);
        assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);
        mgr.shutdown().await.unwrap();
    }

    // 2. crash_now
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            ..
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_default_outcome(ScriptedOutcome {
            crash_after: Some(Duration::from_millis(30)),
            ..Default::default()
        });
        let mgr = ConnectionManager::spawn(
            store,
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            clock,
            id_gen,
            ManagerOptions::default(),
        );
        let mut rx = mgr.subscribe();
        mgr.connect(&p_a, "r1").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while rx.borrow().state != ConnectionState::Failed {
                rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(mgr.status().last_error, Some(ErrorCode::EngineCrashed));
        assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);
        mgr.shutdown().await.unwrap();
    }

    // 3. verifier failure
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            ..
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        let verifier = Arc::new(ScriptedVerifier::new(backend.clone()));
        verifier.set_default_fail(Some(ErrorCode::ConnectVerifyFailed));
        let mgr = ConnectionManager::spawn(
            store,
            backend.clone(),
            verifier,
            clock,
            id_gen,
            ManagerOptions::default(),
        );
        let err = mgr.connect(&p_a, "r1").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ConnectVerifyFailed);
        assert_eq!(mgr.status().state, ConnectionState::Failed);
        assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);
        mgr.shutdown().await.unwrap();
    }

    // 4. fail_stop
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            ..
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_default_outcome(ScriptedOutcome {
            fail_stop: true,
            ..Default::default()
        });
        let mgr = ConnectionManager::spawn(
            store,
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            clock,
            id_gen,
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "r1").await.unwrap();
        let err = mgr.disconnect("r2").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::TeardownIncomplete);
        assert_eq!(mgr.status().state, ConnectionState::Failed);
        assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 1);
        mgr.shutdown().await.unwrap();
    }

    // 5. hang_stop with 1 s timeout -> TEARDOWN_INCOMPLETE, then repair() -> Disconnected
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            ..
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_default_outcome(ScriptedOutcome {
            hang_stop: true,
            ..Default::default()
        });
        let mgr = ConnectionManager::spawn(
            store,
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            clock,
            id_gen,
            ManagerOptions {
                stop_timeout: Duration::from_secs(1),
                ..Default::default()
            },
        );
        mgr.connect(&p_a, "r1").await.unwrap();
        let err = mgr.disconnect("r2").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::TeardownIncomplete);
        assert_eq!(mgr.status().state, ConnectionState::Failed);

        let repaired = mgr.repair().await.unwrap();
        assert_eq!(repaired.state, ConnectionState::Disconnected);
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);
        mgr.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn idempotency_replay_busy_and_cancel_during_connecting() {
    let TestEnv {
        tmp: _tmp,
        store,
        clock,
        id_gen,
        p_a,
        p_b,
    } = setup_env();
    let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
    let mgr = ConnectionManager::spawn(
        store,
        backend.clone(),
        Arc::new(AlwaysOkVerifier),
        clock,
        id_gen,
        ManagerOptions::default(),
    );

    // Disconnect while disconnected is a no-op.
    assert_eq!(
        mgr.disconnect("d0").await.unwrap().state,
        ConnectionState::Disconnected
    );
    assert_eq!(backend.stop_calls.load(Ordering::SeqCst), 0);

    // Connect + replay same request_id + connect same profile
    let st1 = mgr.connect(&p_a, "req-dup").await.unwrap();
    let st2 = mgr.connect(&p_a, "req-dup").await.unwrap();
    assert_eq!(st1.session_id, st2.session_id);
    assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);

    let st3 = mgr.connect(&p_a, "req-other").await.unwrap();
    assert_eq!(st3.session_id, st1.session_id);
    assert_eq!(backend.start_calls.load(Ordering::SeqCst), 1);

    mgr.disconnect("d1").await.unwrap();

    // Slow start: connect during Connecting gives BUSY, disconnect cancels.
    backend.set_default_outcome(ScriptedOutcome {
        start_delay: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    let m1 = mgr.clone();
    let pa = p_a.clone();
    let h_connect = tokio::spawn(async move { m1.connect(&pa, "c-slow").await });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(mgr.status().state, ConnectionState::Connecting);
    let busy_err = mgr.connect(&p_b, "c-busy").await.unwrap_err();
    assert_eq!(busy_err.code, ErrorCode::Busy);

    let cancel_res = mgr.disconnect("c-cancel").await.unwrap();
    assert_eq!(cancel_res.state, ConnectionState::Disconnected);
    let _ = h_connect.await.unwrap();

    mgr.shutdown().await.unwrap();
}

#[tokio::test]
async fn switching_and_rollback_scenarios() {
    // 1. Successful switch A -> B
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        let mgr = ConnectionManager::spawn(
            Arc::clone(&store),
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            Arc::clone(&clock),
            Arc::clone(&id_gen),
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "c1").await.unwrap();
        let st_b = mgr.connect(&p_b, "c2").await.unwrap();
        assert_eq!(st_b.state, ConnectionState::Connected);
        assert_eq!(st_b.profile_id.as_deref(), Some(p_b.as_str()));
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 1);
        assert_eq!(backend.live_profile().as_deref(), Some("ProfileB"));

        let sessions = SessionRepo::new(&store, clock.as_ref(), id_gen.as_ref())
            .list_all()
            .unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].end_reason, Some(EndReason::Switch));
        assert!(sessions[1].ended_at.is_none());

        mgr.shutdown().await.unwrap();
    }

    // 2. New start fails and rollback succeeds
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_profile_outcome(
            "ProfileB",
            ScriptedOutcome {
                fail_start: Some(ErrorCode::EngineStartFailed),
                ..Default::default()
            },
        );
        let mgr = ConnectionManager::spawn(
            Arc::clone(&store),
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            Arc::clone(&clock),
            Arc::clone(&id_gen),
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "c1").await.unwrap();
        let st = mgr.connect(&p_b, "c2").await.unwrap();
        assert_eq!(st.state, ConnectionState::Connected);
        assert_eq!(st.profile_id.as_deref(), Some(p_a.as_str()));
        assert_eq!(st.last_error, Some(ErrorCode::SwitchFailedRolledBack));
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 1);

        let audits = AuditRepo::new(&store, clock.as_ref())
            .list(20, None)
            .unwrap();
        assert!(audits
            .iter()
            .any(|a| a.event == AuditEvent::SwitchRolledBack));

        mgr.shutdown().await.unwrap();
    }

    // 3. New verification fails and rollback fails -> Failed with SWITCH_FAILED, live_engines == 0
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        let verifier = Arc::new(ScriptedVerifier::new(backend.clone()));
        let mgr = ConnectionManager::spawn(
            Arc::clone(&store),
            backend.clone(),
            verifier.clone(),
            Arc::clone(&clock),
            Arc::clone(&id_gen),
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "c1").await.unwrap();
        verifier.set_profile_result("ProfileB", Err(ErrorCode::ConnectVerifyFailed));
        verifier.set_profile_result("ProfileA", Err(ErrorCode::ConnectVerifyFailed));

        let err = mgr.connect(&p_b, "c2").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::SwitchFailed);
        assert_eq!(mgr.status().state, ConnectionState::Failed);
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);

        mgr.shutdown().await.unwrap();
    }

    // 4. Rollback disabled -> Failed with SWITCH_FAILED
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let settings = SettingsRepo::new(&store, clock.as_ref());
        settings.set("rollback_on_switch_failure", "false").unwrap();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_profile_outcome(
            "ProfileB",
            ScriptedOutcome {
                fail_start: Some(ErrorCode::EngineStartFailed),
                ..Default::default()
            },
        );
        let mgr = ConnectionManager::spawn(
            Arc::clone(&store),
            backend.clone(),
            Arc::new(AlwaysOkVerifier),
            Arc::clone(&clock),
            Arc::clone(&id_gen),
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "c1").await.unwrap();
        let err = mgr.connect(&p_b, "c2").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::SwitchFailed);
        assert_eq!(mgr.status().state, ConnectionState::Failed);
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);

        mgr.shutdown().await.unwrap();
    }

    // 5. Disconnect during switching gives BUSY
    {
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        backend.set_profile_outcome(
            "ProfileB",
            ScriptedOutcome {
                start_delay: Some(Duration::from_millis(250)),
                ..Default::default()
            },
        );
        let mgr = ConnectionManager::spawn(
            store,
            backend,
            Arc::new(AlwaysOkVerifier),
            clock,
            id_gen,
            ManagerOptions::default(),
        );
        mgr.connect(&p_a, "c1").await.unwrap();
        let m1 = mgr.clone();
        let pb = p_b.clone();
        let h_sw = tokio::spawn(async move { m1.connect(&pb, "sw").await });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mgr.status().state, ConnectionState::Switching);
        let err = mgr.disconnect("d-busy").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
        h_sw.await.unwrap().unwrap();
        mgr.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn recover_closes_open_sessions_with_app_exit() {
    let TestEnv {
        tmp,
        store,
        clock,
        id_gen,
        p_a,
        ..
    } = setup_env();
    let sessions = SessionRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let s = sessions.open(&p_a, ConnectionMode::Proxy, None).unwrap();
    assert!(s.ended_at.is_none());

    ConnectionManager::recover(tmp.path(), &store, clock.as_ref())
        .await
        .unwrap();

    let all = sessions.list_all().unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].ended_at.is_some());
    assert_eq!(all[0].end_reason, Some(EndReason::AppExit));
}

struct Xorshift64(u64);

impl Xorshift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[tokio::test]
async fn stress_500_sequences_across_three_seeds() {
    let seeds = [
        0x1234_5678_9abc_def0u64,
        0xdead_beef_cafe_babeu64,
        0x0bad_f00d_face_1234u64,
    ];

    for seed in seeds {
        eprintln!("stress_500 running seed=0x{seed:016x}");
        let mut rng = Xorshift64(seed);
        let TestEnv {
            tmp: _tmp,
            store,
            clock,
            id_gen,
            p_a,
            p_b,
        } = setup_env();
        let backend = Arc::new(FakeBackend::new(ConnectionMode::Proxy));
        let verifier = Arc::new(ScriptedVerifier::new(backend.clone()));
        let mgr = ConnectionManager::spawn(
            Arc::clone(&store),
            backend.clone(),
            verifier.clone(),
            Arc::clone(&clock),
            Arc::clone(&id_gen),
            ManagerOptions {
                stop_timeout: Duration::from_millis(200),
                ..Default::default()
            },
        );

        for step in 0..500u64 {
            let op = rng.next() % 10;
            let req = format!("s-{seed}-{step}");
            match op {
                0..=2 => {
                    let _ = mgr.connect(&p_a, req).await;
                }
                3..=5 => {
                    let _ = mgr.connect(&p_b, req).await;
                }
                6 => {
                    let _ = mgr.disconnect(req).await;
                }
                7 => {
                    backend.trigger_crash();
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                8 => {
                    // Toggle failure injection briefly
                    let fail = if rng.next() % 2 == 0 {
                        Some(ErrorCode::EngineStartFailed)
                    } else {
                        None
                    };
                    backend.set_profile_outcome(
                        "ProfileB",
                        ScriptedOutcome {
                            fail_start: fail,
                            ..Default::default()
                        },
                    );
                    if rng.next() % 3 == 0 {
                        verifier.set_default_fail(Some(ErrorCode::ConnectVerifyFailed));
                    } else {
                        verifier.set_default_fail(None);
                    }
                }
                _ => {
                    let _ = mgr.repair().await;
                }
            }

            let st = mgr.status();
            if st.state == ConnectionState::Connected {
                assert_eq!(backend.live_engines.load(Ordering::SeqCst), 1);
                let expected_name = if st.profile_id.as_deref() == Some(p_a.as_str()) {
                    "ProfileA"
                } else {
                    "ProfileB"
                };
                assert_eq!(backend.live_profile().as_deref(), Some(expected_name));
            }
        }

        // Clear any failure injection and shut down cleanly.
        backend.set_default_outcome(ScriptedOutcome::default());
        backend.set_profile_outcome("ProfileB", ScriptedOutcome::default());
        verifier.set_default_fail(None);
        let _ = mgr.repair().await;
        mgr.shutdown().await.unwrap();

        let final_st = mgr.status();
        assert!(
            matches!(
                final_st.state,
                ConnectionState::Disconnected | ConnectionState::Failed
            ),
            "manager not idle: {:?}",
            final_st.state
        );
        assert_eq!(backend.live_engines.load(Ordering::SeqCst), 0);

        let sessions = SessionRepo::new(&store, clock.as_ref(), id_gen.as_ref())
            .list_all()
            .unwrap();
        assert!(
            sessions.iter().all(|s| s.ended_at.is_some()),
            "unclosed session row found"
        );
    }
}
