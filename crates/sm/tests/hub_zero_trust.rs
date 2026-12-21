//! End-to-end and zero-trust security negative tests for the embedded `sm hub`
//! server, blind ciphertext storage sync, and E2EE reverse-tunnel peer RPC.

#[allow(dead_code)]
#[path = "../src/hub.rs"]
mod hub;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fs_err as fs;
use hub::{
    call_peer_via_hub, hub_list_online, parse_hub_addr, read_frame, resolve_target_machine_id,
    spawn_hub_tunnel_worker, sync_via_hub, write_frame, HubAuthFrame, HubAuthResultFrame,
    HubChallengeFrame, HubClientError, HubClientRole, HubErrorCode, HubRelayResult, HubRequest,
    HubResponse, HubServer, HubServerConfig, HubToTunnelFrame, HubTunnelHandler, TunnelToHubFrame,
    HUB_PROTOCOL_VERSION, MAX_AUTH_FRAME_BYTES, MAX_HUB_FRAME_BYTES,
};
use serde_json::json;
use sm_core::hub_e2ee::{
    decode_base64, derive_cluster_id, encode_base64, generate_challenge_nonce, new_hub_request_id,
    now_unix_secs, seal_e2ee_frame, verify_hub_auth_mac, HubAuthToken,
};
use sm_core::{
    export_package, import_package, ConfigProfileInput, Error, ExportOptions, LocalMachineIdentity,
    MachineStore, MigrationKey, ProfileStore, SecretKind, SmPaths, Vault, SYNC_ENVELOPE_MAGIC,
};
use tempfile::tempdir;
use tokio::net::TcpListener;

/// Helper: create two managed nodes sharing the same vault master key and
/// cluster key inside isolated temporary `SM_HOME` directories.
fn setup_two_nodes() -> (
    tempfile::TempDir,
    SmPaths,
    SmPaths,
    LocalMachineIdentity,
    LocalMachineIdentity,
    String,
) {
    let base = tempdir().unwrap();
    let dir_a = base.path().join("node-a");
    let dir_b = base.path().join("node-b");
    let pkg = base.path().join("seed.smpkg");

    let paths_a = SmPaths::from_root(&dir_a);
    let paths_b = SmPaths::from_root(&dir_b);

    let password = "hub-test-vault-password".to_string();
    Vault::new(paths_a.clone()).init(&password).unwrap();

    let mig_key = MigrationKey::generate();
    export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
    import_package(&pkg, &paths_b, &mig_key).unwrap();
    Vault::new(paths_b.clone()).unlock(&password).unwrap();

    let id_a = LocalMachineIdentity::init_cluster(&paths_a, "node-a").unwrap();
    let id_b = LocalMachineIdentity::join_cluster(&paths_b, "node-b", &id_a.cluster_key).unwrap();

    (base, paths_a, paths_b, id_a, id_b, password)
}

fn collect_all_bytes_recursively(dir: &Path, out: &mut Vec<u8>, names: &mut Vec<String>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            names.push(name.to_string());
        }
        if path.is_dir() {
            collect_all_bytes_recursively(&path, out, names);
        } else if path.is_file() {
            out.extend_from_slice(&fs::read(&path).unwrap());
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn hub_auth_token_permissions_addr_parsing_and_challenge_auth_rejection() {
    // Address parser accepts tcp://, smhub://, bare host:port, and IPv6.
    assert_eq!(parse_hub_addr("127.0.0.1:8443").unwrap(), "127.0.0.1:8443");
    assert_eq!(
        parse_hub_addr("tcp://127.0.0.1:8443/").unwrap(),
        "127.0.0.1:8443"
    );
    assert_eq!(
        parse_hub_addr("smhub://hub.local:9000").unwrap(),
        "hub.local:9000"
    );
    assert_eq!(parse_hub_addr("tcp://[::1]:9000").unwrap(), "[::1]:9000");
    assert!(parse_hub_addr("http://127.0.0.1:8443").is_err());
    assert!(parse_hub_addr("127.0.0.1:0").is_err());
    assert!(parse_hub_addr("127.0.0.1").is_err());

    // Token generation, file persistence with 0600 check, and Debug redaction.
    let tmp = tempdir().unwrap();
    let token_path = tmp.path().join("hub.token");
    let (token, created) = HubAuthToken::load_or_generate_file(&token_path).unwrap();
    assert!(created);
    let token_text = token.to_token_string();
    assert!(token_text.starts_with("smhub1_"));
    assert_eq!(format!("{token:?}"), "HubAuthToken([REDACTED])");

    let (reloaded, created2) = HubAuthToken::load_or_generate_file(&token_path).unwrap();
    assert!(!created2);
    assert_eq!(token, reloaded);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let bad_token_path = tmp.path().join("insecure.token");
        token.write_to_file(&bad_token_path).unwrap();
        fs::set_permissions(&bad_token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(HubAuthToken::read_from_file(&bad_token_path).is_err());
    }

    // Start real Hub server on 127.0.0.1:0.
    let hub_data = tmp.path().join("hub-data");
    let server = HubServer::bind(HubServerConfig::new(
        "127.0.0.1:0",
        &hub_data,
        token.clone(),
    ))
    .await
    .unwrap();
    let hub_addr = format!("smhub://{}", server.local_addr());
    let hub_handle = server.spawn();

    // Valid token succeeds.
    let online = hub_list_online(&hub_addr, &token, "client-1", None)
        .await
        .unwrap();
    assert!(online.is_empty());

    // Wrong token is rejected with AuthFailed via challenge-response.
    let wrong_token = HubAuthToken::generate();
    let err = hub_list_online(&hub_addr, &wrong_token, "client-1", None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ),
        "expected AuthFailed, got: {err:#}"
    );

    // Wire-level verification: HubAuthFrame never contains raw hub_token text.
    let mut raw_stream = tokio::net::TcpStream::connect(hub_handle.local_addr())
        .await
        .unwrap();
    let challenge: HubChallengeFrame = read_frame(&mut raw_stream, MAX_AUTH_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(challenge.version, HUB_PROTOCOL_VERSION);
    let challenge_json = serde_json::to_string(&challenge).unwrap();
    assert!(!challenge_json.contains(token_text.as_str()));

    hub_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_nodes_blind_storage_sync_with_tombstones_and_zero_disk_leakage() {
    let (base, paths_a, paths_b, id_a, id_b, password) = setup_two_nodes();
    let vault_a = Vault::new(paths_a.clone());
    let vault_b = Vault::new(paths_b.clone());

    let secret_alpha = "SUPER_SECRET_ALPHA_9999";
    let secret_beta = "SUPER_SECRET_BETA_8888";
    let memo_alpha = "UniqueAlphaMemoForZeroTrustCheck";
    let memo_beta = "UniqueBetaMemoForZeroTrustCheck";

    vault_a
        .set_with_description(
            "prod/db-pass",
            SecretKind::Password,
            secret_alpha.into(),
            Some(memo_alpha.into()),
        )
        .unwrap();
    vault_a
        .set(
            "temp/ephemeral",
            SecretKind::Token,
            "will-be-deleted".into(),
        )
        .unwrap();
    ProfileStore::new(paths_a.clone())
        .set_config(ConfigProfileInput {
            name: "app/prod".into(),
            data: json!({"db_pass": {"$secret": "prod/db-pass"}}),
            labels: vec!["prod".into()],
            description: Some("Prod config profile".into()),
            via_machine: None,
        })
        .unwrap();

    vault_b
        .set_with_description(
            "prod/api-token",
            SecretKind::Token,
            secret_beta.into(),
            Some(memo_beta.into()),
        )
        .unwrap();

    // Start Hub server with private blind-storage directory.
    let hub_dir = base.path().join("hub-storage");
    let token = HubAuthToken::generate();
    let server = HubServer::bind(HubServerConfig::new(
        "tcp://127.0.0.1:0",
        &hub_dir,
        token.clone(),
    ))
    .await
    .unwrap();
    let hub_addr = format!("tcp://{}", server.local_addr());
    let hub_handle = server.spawn();

    // Lock node B before syncing: ciphertext sync via Hub must succeed while locked!
    vault_b.lock().unwrap();
    assert!(!vault_b.is_unlocked());

    // Round 1: A pushes, B pulls A + pushes B, A pulls B.
    let rep_a1 = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_a1.pulled_peers, 0);
    assert!(rep_a1.pushed_bytes > SYNC_ENVELOPE_MAGIC.len());

    let rep_b1 = sync_via_hub(&paths_b, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_b1.pulled_peers, 1);
    assert_eq!(rep_b1.merged.secrets_added, 2);
    assert_eq!(rep_b1.merged.profiles_added, 1);

    let rep_a2 = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_a2.pulled_peers, 1);
    assert_eq!(rep_a2.merged.secrets_added, 1);

    // Unlock node B and verify full convergence of secrets, values, memos, and profiles.
    vault_b.unlock(&password).unwrap();
    assert_eq!(vault_a.get("prod/api-token").unwrap().value(), secret_beta);
    assert_eq!(vault_b.get("prod/db-pass").unwrap().value(), secret_alpha);
    assert_eq!(
        vault_b
            .describe("prod/db-pass")
            .unwrap()
            .description
            .as_deref(),
        Some(memo_alpha)
    );
    assert_eq!(
        vault_b.get("temp/ephemeral").unwrap().value(),
        "will-be-deleted"
    );
    assert_eq!(
        ProfileStore::new(paths_a.clone()).list(None).unwrap(),
        ProfileStore::new(paths_b.clone()).list(None).unwrap()
    );

    // Tombstone deletion propagation: A deletes `temp/ephemeral`, syncs A -> Hub -> B.
    vault_a.rm("temp/ephemeral").unwrap();
    sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    let rep_b2 = sync_via_hub(&paths_b, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_b2.merged.secrets_deleted, 1);
    assert!(matches!(
        vault_b.get("temp/ephemeral"),
        Err(Error::NotFound(_))
    ));

    // Verify Hub blind-storage directory permissions, cluster isolation, magic header, and zero plaintext/metadata leakage.
    let cluster_key_bytes = id_a.cluster_key_bytes().unwrap();
    let cluster_id = derive_cluster_id(&cluster_key_bytes);
    let bundles_dir = hub_dir.join("bundles").join(&cluster_id);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&bundles_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for machine_id in [&id_a.machine_id, &id_b.machine_id] {
            let bundle_file = bundles_dir.join(format!("{machine_id}.smsync"));
            assert!(bundle_file.is_file());
            assert_eq!(
                fs::metadata(&bundle_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let raw = fs::read(&bundle_file).unwrap();
            assert_eq!(&raw[..SYNC_ENVELOPE_MAGIC.len()], SYNC_ENVELOPE_MAGIC);
        }
    }

    let mut disk_bytes = Vec::new();
    let mut disk_names = Vec::new();
    collect_all_bytes_recursively(&hub_dir, &mut disk_bytes, &mut disk_names);
    let forbidden_strings = [
        secret_alpha,
        secret_beta,
        "will-be-deleted",
        "prod/db-pass",
        "prod/api-token",
        "temp/ephemeral",
        memo_alpha,
        memo_beta,
        "Prod config profile",
        &id_a.cluster_key,
    ];
    for needle in forbidden_strings {
        assert!(
            !contains_subslice(&disk_bytes, needle.as_bytes()),
            "hub disk storage leaked forbidden string '{needle}'"
        );
        for name in &disk_names {
            assert!(
                !name.contains(needle),
                "hub filename '{name}' leaked '{needle}'"
            );
        }
    }
    assert!(
        !contains_subslice(&disk_bytes, &*cluster_key_bytes),
        "hub disk storage leaked raw cluster_key bytes"
    );

    hub_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn reverse_tunnel_e2ee_peer_calls_by_id_name_and_concurrent_requests() {
    let (base, paths_a, _paths_b, id_a, id_b, _password) = setup_two_nodes();

    // Register node B in node A's trusted MachineStore to also verify local resolution.
    MachineStore::new(paths_a.clone())
        .upsert(
            id_b.to_machine_record(Some("Internal node B".into()), None, true)
                .unwrap(),
        )
        .unwrap();

    let hub_dir = base.path().join("hub-tunnel");
    let token = HubAuthToken::generate();
    let server = HubServer::bind(HubServerConfig::new("127.0.0.1:0", &hub_dir, token.clone()))
        .await
        .unwrap();
    let hub_addr = format!("smhub://{}", server.local_addr());
    let hub_handle = server.spawn();

    // Node B connects outbound to Hub (zero inbound listening ports on B!).
    let seen_calls = Arc::new(AtomicUsize::new(0));
    let seen_calls_clone = Arc::clone(&seen_calls);
    let expected_caller = id_a.machine_id.clone();
    let handler: HubTunnelHandler = Arc::new(move |from_machine_id, req| {
        let counter = Arc::clone(&seen_calls_clone);
        let expected_caller = expected_caller.clone();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            assert_eq!(from_machine_id, expected_caller);
            let n = req.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
            let cmd = req.get("op").and_then(|v| v.as_str()).unwrap_or("echo");
            json!({
                "ok": true,
                "executed_by": "node-b",
                "from": from_machine_id,
                "op": cmd,
                "doubled": n * 2,
            })
        })
    });

    let mut tunnel_b = spawn_hub_tunnel_worker(
        hub_addr.clone(),
        token.clone(),
        id_b.clone(),
        Arc::clone(&handler),
    );
    tunnel_b
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();
    assert!(tunnel_b.is_connected());

    let cluster_id = derive_cluster_id(&id_a.cluster_key_bytes().unwrap());

    // Online roster lists node B cleanly within the same cluster namespace.
    let online = hub_list_online(&hub_addr, &token, &id_a.machine_id, Some(&cluster_id))
        .await
        .unwrap();
    assert_eq!(online.len(), 1);
    assert_eq!(online[0].machine_id, id_b.machine_id);
    assert_eq!(online[0].machine_name, "node-b");

    // Trusted local MachineStore resolution maps name -> exact machine_id (never trusts Hub ListOnline).
    let resolved_local = resolve_target_machine_id(&paths_a, "node-b").unwrap();
    assert_eq!(resolved_local, id_b.machine_id);
    assert!(matches!(
        resolve_target_machine_id(&paths_a, "unknown-peer"),
        Err(Error::NotFound(_))
    ));

    // Call by exact machine_id.
    let resp1 = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"op": "workspace.read", "n": 21}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(resp1["ok"], true);
    assert_eq!(resp1["executed_by"], "node-b");
    assert_eq!(resp1["doubled"], 42);

    // Call using locally-resolved machine_id for "node-b".
    let resp2 = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &resolved_local,
        &json!({"op": "use.ssh", "n": 7}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(resp2["op"], "use.ssh");
    assert_eq!(resp2["doubled"], 14);

    // Concurrent calls all complete accurately.
    let mut handles = Vec::new();
    for i in 1u64..=5 {
        let addr = hub_addr.clone();
        let tok = token.clone();
        let caller = id_a.clone();
        let target = id_b.machine_id.clone();
        handles.push(tokio::spawn(async move {
            let res = call_peer_via_hub(&addr, &tok, &caller, &target, &json!({"n": i}), 5_000)
                .await
                .unwrap();
            assert_eq!(res["doubled"], i * 2);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(seen_calls.load(Ordering::SeqCst), 7);

    // Second tunnel with the same machine_id supersedes the previous connection cleanly.
    let mut tunnel_b_replacement =
        spawn_hub_tunnel_worker(hub_addr.clone(), token.clone(), id_b.clone(), handler);
    tunnel_b_replacement
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let online_after = hub_list_online(&hub_addr, &token, &id_a.machine_id, Some(&cluster_id))
        .await
        .unwrap();
    assert_eq!(online_after.len(), 1);
    assert_eq!(online_after[0].machine_id, id_b.machine_id);

    // Shut down old worker first so it doesn't loop reconnecting and supersede replacement.
    tunnel_b.shutdown().await.unwrap();
    tunnel_b_replacement
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();
    let resp3 = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"n": 9}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(resp3["doubled"], 18);

    tunnel_b_replacement.shutdown().await.unwrap();
    hub_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn zero_trust_negative_wrong_cluster_key_offline_and_hub_restart_reconnect() {
    let (base, _paths_a, _paths_b, id_a, id_b, _password) = setup_two_nodes();
    // Malicious node C holds the valid HubAuthToken, but belongs to a DIFFERENT cluster_key!
    let id_c_rogue = LocalMachineIdentity::new_cluster("rogue-c").unwrap();
    assert_ne!(
        *id_a.cluster_key_bytes().unwrap(),
        *id_c_rogue.cluster_key_bytes().unwrap()
    );

    let hub_dir = base.path().join("hub-neg");
    let token = HubAuthToken::generate();
    let server = HubServer::bind(HubServerConfig::new("127.0.0.1:0", &hub_dir, token.clone()))
        .await
        .unwrap();
    let bound_addr = server.local_addr();
    let hub_addr = format!("tcp://{bound_addr}");
    let hub_handle = server.spawn();

    // 1. Offline target returns explicit TargetOffline error.
    let offline_err = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"op": "ping"}),
        3_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            offline_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::TargetOffline(_))
        ),
        "expected TargetOffline, got: {offline_err:#}"
    );

    // 2. Start node B tunnel worker with handler invocation counter.
    let invocations = Arc::new(AtomicUsize::new(0));
    let inv_clone = Arc::clone(&invocations);
    let handler: HubTunnelHandler = Arc::new(move |from, req| {
        let counter = Arc::clone(&inv_clone);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            json!({"ok": true, "from": from, "echo": req})
        })
    });

    let mut tunnel_b =
        spawn_hub_tunnel_worker(hub_addr.clone(), token.clone(), id_b.clone(), handler);
    tunnel_b
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // 3. Rogue node C (valid hub_token, WRONG cluster_key) is isolated by cluster_id AND
    // rejected before handler runs!
    let rogue_err = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_c_rogue,
        &id_b.machine_id,
        &json!({"op": "malicious"}),
        5_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            rogue_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_) | HubClientError::TargetOffline(_))
        ),
        "expected AuthFailed or cluster-isolated TargetOffline for wrong cluster_key, got: {rogue_err:#}"
    );
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        0,
        "node B handler must NEVER execute on rogue cluster_key attempt"
    );

    // 4. Legitimate node A succeeds before Hub restart.
    let ok_before = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"phase": "before-restart"}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(ok_before["ok"], true);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    // 5. Shut down Hub, restart a brand-new Hub on the SAME port, and verify worker auto-reconnects!
    let gen_before = tunnel_b.connect_count();
    hub_handle.shutdown().await.unwrap();

    let restarted = HubServer::bind(HubServerConfig::new(
        bound_addr.to_string(),
        &hub_dir,
        token.clone(),
    ))
    .await
    .unwrap();
    let restarted_handle = restarted.spawn();

    tunnel_b
        .wait_reconnect_after(gen_before, Duration::from_secs(5))
        .await
        .unwrap();

    let ok_after = call_peer_via_hub(
        &hub_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"phase": "after-restart"}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(ok_after["ok"], true);
    assert_eq!(ok_after["echo"]["phase"], "after-restart");
    assert_eq!(invocations.load(Ordering::SeqCst), 2);

    tunnel_b.shutdown().await.unwrap();
    restarted_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn compromised_hub_tampering_from_id_ciphertext_replay_and_response_are_rejected() {
    let (_base, _paths_a, _paths_b, id_a, id_b, _password) = setup_two_nodes();
    let token = HubAuthToken::generate();
    let cluster_key = id_a.cluster_key_bytes().unwrap();

    // --- Part A: Compromised Hub attacks tunnel worker B directly ---
    let malicious_hub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let malicious_addr = format!("tcp://{}", malicious_hub.local_addr().unwrap());

    let invocations = Arc::new(AtomicUsize::new(0));
    let inv_clone = Arc::clone(&invocations);
    let handler: HubTunnelHandler = Arc::new(move |from, req| {
        let counter = Arc::clone(&inv_clone);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            json!({"ok": true, "from": from, "req": req})
        })
    });

    let mut tunnel_b =
        spawn_hub_tunnel_worker(malicious_addr.clone(), token.clone(), id_b.clone(), handler);

    // Accept node B's outbound tunnel connection as a compromised Hub.
    let (mut conn, _) = malicious_hub.accept().await.unwrap();
    let nonce = generate_challenge_nonce();
    write_frame(
        &mut conn,
        &HubChallengeFrame {
            version: HUB_PROTOCOL_VERSION,
            nonce_b64: encode_base64(&nonce),
            server_time: now_unix_secs(),
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await
    .unwrap();
    let auth: HubAuthFrame = read_frame(&mut conn, MAX_AUTH_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(auth.role, HubClientRole::Tunnel);
    assert!(verify_hub_auth_mac(
        &token,
        &nonce,
        auth.role.as_str(),
        &auth.machine_id,
        auth.machine_name.as_deref(),
        auth.platform.as_deref(),
        auth.cluster_id.as_deref(),
        &auth.mac_b64
    ));
    write_frame(
        &mut conn,
        &HubAuthResultFrame {
            ok: true,
            error_code: None,
            error: None,
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await
    .unwrap();
    tunnel_b
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Craft a legitimate E2EE frame sealed by node A for node B.
    let req_id = new_hub_request_id();
    let valid_frame = seal_e2ee_frame(
        &cluster_key,
        &req_id,
        &id_a.machine_id,
        &id_b.machine_id,
        false,
        br#"{"action":"sensitive-op"}"#,
    )
    .unwrap();

    // Attack 1: Compromised Hub tampers with outer `from_machine_id` (spoofs sender).
    write_frame(
        &mut conn,
        &HubToTunnelFrame::RelayRequest {
            request_id: req_id.clone(),
            from_machine_id: "spoofed-sender".into(),
            to_machine_id: id_b.machine_id.clone(),
            e2ee_frame: valid_frame.clone(),
        },
        MAX_HUB_FRAME_BYTES,
    )
    .await
    .unwrap();
    let reply1: TunnelToHubFrame = read_frame(&mut conn, MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        reply1,
        TunnelToHubFrame::RelayError {
            code: HubErrorCode::AuthFailed,
            ..
        }
    ));
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    // Attack 2: Compromised Hub flips 1 bit inside `e2ee_frame` ciphertext.
    let mut raw_frame = decode_base64(&valid_frame).unwrap();
    let last = raw_frame.len() - 1;
    raw_frame[last] ^= 0x01;
    let tampered_frame = encode_base64(&raw_frame);
    write_frame(
        &mut conn,
        &HubToTunnelFrame::RelayRequest {
            request_id: req_id.clone(),
            from_machine_id: id_a.machine_id.clone(),
            to_machine_id: id_b.machine_id.clone(),
            e2ee_frame: tampered_frame,
        },
        MAX_HUB_FRAME_BYTES,
    )
    .await
    .unwrap();
    let reply2: TunnelToHubFrame = read_frame(&mut conn, MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        reply2,
        TunnelToHubFrame::RelayError {
            code: HubErrorCode::AuthFailed,
            ..
        }
    ));
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    // Legitimate delivery succeeds exactly once...
    write_frame(
        &mut conn,
        &HubToTunnelFrame::RelayRequest {
            request_id: req_id.clone(),
            from_machine_id: id_a.machine_id.clone(),
            to_machine_id: id_b.machine_id.clone(),
            e2ee_frame: valid_frame.clone(),
        },
        MAX_HUB_FRAME_BYTES,
    )
    .await
    .unwrap();
    let reply3: TunnelToHubFrame = read_frame(&mut conn, MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reply3, TunnelToHubFrame::RelayResponse { .. }));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    // Attack 3: Compromised Hub replays the exact same valid frame -> rejected by replay guard!
    write_frame(
        &mut conn,
        &HubToTunnelFrame::RelayRequest {
            request_id: req_id.clone(),
            from_machine_id: id_a.machine_id.clone(),
            to_machine_id: id_b.machine_id.clone(),
            e2ee_frame: valid_frame,
        },
        MAX_HUB_FRAME_BYTES,
    )
    .await
    .unwrap();
    let reply4: TunnelToHubFrame = read_frame(&mut conn, MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        reply4,
        TunnelToHubFrame::RelayError {
            code: HubErrorCode::AuthFailed,
            ..
        }
    ));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    tunnel_b.shutdown().await.unwrap();
    drop(conn);
    drop(malicious_hub);

    // --- Part B: Compromised Hub reflects A's own request frame back as a forged response ---
    let reflect_hub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reflect_addr = format!("tcp://{}", reflect_hub.local_addr().unwrap());
    let tok_for_srv = token.clone();
    let id_b_for_srv = id_b.machine_id.clone();

    let srv_task = tokio::spawn(async move {
        let (mut stream, _) = reflect_hub.accept().await.unwrap();
        let nonce = generate_challenge_nonce();
        write_frame(
            &mut stream,
            &HubChallengeFrame {
                version: HUB_PROTOCOL_VERSION,
                nonce_b64: encode_base64(&nonce),
                server_time: now_unix_secs(),
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await
        .unwrap();
        let auth: HubAuthFrame = read_frame(&mut stream, MAX_AUTH_FRAME_BYTES)
            .await
            .unwrap()
            .unwrap();
        assert!(verify_hub_auth_mac(
            &tok_for_srv,
            &nonce,
            auth.role.as_str(),
            &auth.machine_id,
            auth.machine_name.as_deref(),
            auth.platform.as_deref(),
            auth.cluster_id.as_deref(),
            &auth.mac_b64
        ));
        write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: true,
                error_code: None,
                error: None,
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await
        .unwrap();

        // call_peer_via_hub MUST send RelayRpc directly without querying untrusted ListOnline!
        let req: HubRequest = read_frame(&mut stream, MAX_HUB_FRAME_BYTES)
            .await
            .unwrap()
            .unwrap();
        if let HubRequest::RelayRpc {
            request_id,
            from_machine_id,
            e2ee_frame,
            ..
        } = req
        {
            write_frame(
                &mut stream,
                &HubResponse::Ok {
                    bundles: None,
                    peers: None,
                    relay: Some(HubRelayResult {
                        request_id,
                        from_machine_id: id_b_for_srv,
                        to_machine_id: from_machine_id,
                        e2ee_frame, // Reflected request frame (wrong direction + swapped from/to)!
                    }),
                },
                MAX_HUB_FRAME_BYTES,
            )
            .await
            .unwrap();
        } else {
            panic!("expected RelayRpc");
        }
    });

    let reflect_err = call_peer_via_hub(
        &reflect_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"op": "check-reflection"}),
        5_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            reflect_err.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ),
        "expected AuthFailed when Hub reflects request frame, got: {reflect_err:#}"
    );
    srv_task.await.unwrap();
}

#[tokio::test]
async fn hub_cluster_isolation_and_handshake_metadata_mac_binding() {
    let tmp = tempdir().unwrap();
    let token = HubAuthToken::generate();
    let hub_data = tmp.path().join("hub-data");
    let server = HubServer::bind(HubServerConfig::new(
        "127.0.0.1:0",
        &hub_data,
        token.clone(),
    ))
    .await
    .unwrap();
    let hub_addr = format!("smhub://{}", server.local_addr());
    let hub_handle = server.spawn();

    // 1. Tampering `machine_name` / `platform` / `cluster_id` after computing MAC must be rejected.
    let mut raw = tokio::net::TcpStream::connect(hub_handle.local_addr())
        .await
        .unwrap();
    let challenge: HubChallengeFrame = read_frame(&mut raw, MAX_AUTH_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    let sample_id = LocalMachineIdentity::new_cluster("legit-name").unwrap();
    let sample_cid = derive_cluster_id(&sample_id.cluster_key_bytes().unwrap());
    let nonce_vec = decode_base64(&challenge.nonce_b64).unwrap();
    let nonce: [u8; 32] = nonce_vec.try_into().unwrap();
    let mac = sm_core::hub_e2ee::compute_hub_auth_mac_b64(
        &token,
        &nonce,
        HubClientRole::Tunnel.as_str(),
        &sample_id.machine_id,
        Some("legit-name"),
        Some("macos"),
        Some(&sample_cid),
    )
    .unwrap();
    write_frame(
        &mut raw,
        &HubAuthFrame {
            version: HUB_PROTOCOL_VERSION,
            role: HubClientRole::Tunnel,
            machine_id: sample_id.machine_id.clone(),
            machine_name: Some("spoofed-name".into()),
            platform: Some("macos".into()),
            cluster_id: Some(sample_cid),
            mac_b64: mac,
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await
    .unwrap();
    let auth_res: HubAuthResultFrame = read_frame(&mut raw, MAX_AUTH_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !auth_res.ok,
        "Hub must reject auth frame with tampered machine_name: {auth_res:?}"
    );
    assert_eq!(auth_res.error_code, Some(HubErrorCode::AuthFailed));

    // 2. Two distinct clusters sharing the same Hub must have isolated online lists & blind bundles.
    let paths_c1 = SmPaths::from_root(tmp.path().join("cluster-1"));
    let paths_c2 = SmPaths::from_root(tmp.path().join("cluster-2"));
    Vault::new(paths_c1.clone()).init("c1-pass").unwrap();
    Vault::new(paths_c2.clone()).init("c2-pass").unwrap();
    let id_c1 = LocalMachineIdentity::init_cluster(&paths_c1, "node-c1").unwrap();
    let id_c2 = LocalMachineIdentity::init_cluster(&paths_c2, "node-c2").unwrap();
    let cid_1 = derive_cluster_id(&id_c1.cluster_key_bytes().unwrap());
    let cid_2 = derive_cluster_id(&id_c2.cluster_key_bytes().unwrap());
    assert_ne!(cid_1, cid_2);

    // Sync both clusters to the shared Hub: each cluster stores under its own cluster_id dir.
    sync_via_hub(&paths_c1, &hub_addr, &token).await.unwrap();
    sync_via_hub(&paths_c2, &hub_addr, &token).await.unwrap();
    assert!(hub_data
        .join("bundles")
        .join(&cid_1)
        .join(format!("{}.smsync", id_c1.machine_id))
        .is_file());
    assert!(hub_data
        .join("bundles")
        .join(&cid_2)
        .join(format!("{}.smsync", id_c2.machine_id))
        .is_file());

    // Online reverse tunnel for cluster 1 must not be visible to cluster 2.
    let handler: HubTunnelHandler = Arc::new(|_from, _req| Box::pin(async { json!({"ok": true}) }));
    let tunnel_c1 =
        spawn_hub_tunnel_worker(hub_addr.clone(), token.clone(), id_c1.clone(), handler);
    let mut c1_seen = false;
    for _ in 0..40 {
        let online = hub_list_online(&hub_addr, &token, &id_c1.machine_id, Some(&cid_1))
            .await
            .unwrap();
        if online.iter().any(|p| p.machine_id == id_c1.machine_id) {
            c1_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(c1_seen, "cluster 1 must see its own online tunnel");

    let online_c2 = hub_list_online(&hub_addr, &token, &id_c2.machine_id, Some(&cid_2))
        .await
        .unwrap();
    assert!(
        online_c2.is_empty(),
        "cluster 2 must not see cluster 1's online peers: {online_c2:?}"
    );

    // Unknown machine name in local MachineStore must fail with NotFound (never trust Hub ListOnline).
    assert!(resolve_target_machine_id(&paths_c2, "node-c1").is_err());

    tunnel_c1.shutdown().await.unwrap();
    hub_handle.shutdown().await.unwrap();
}
