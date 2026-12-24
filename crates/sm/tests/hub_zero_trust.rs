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
    call_peer_via_hub, compute_hub_client_auth_v2_mac_b64, compute_hub_server_auth_v2_mac_b64,
    derive_hub_session_keys, hub_list_online, parse_hub_addr, read_frame,
    resolve_target_machine_id, spawn_hub_tunnel_worker, sync_via_hub,
    verify_hub_client_auth_v2_mac, write_frame, HubAuthFrame, HubAuthResultFrame,
    HubChallengeFrame, HubClientError, HubClientRole, HubEncryptedTransport, HubErrorCode,
    HubRelayResult, HubRequest, HubResponse, HubServer, HubServerConfig, HubToTunnelFrame,
    HubTransportSide, HubTunnelHandler, TunnelToHubFrame, HUB_PROTOCOL_VERSION,
    MAX_AUTH_FRAME_BYTES, MAX_HUB_FRAME_BYTES,
};
use serde_json::json;
use sm_core::hub_e2ee::{
    decode_base64, derive_cluster_id, encode_base64, generate_challenge_nonce, new_hub_request_id,
    now_unix_secs, seal_e2ee_frame, HubAuthToken,
};
use sm_core::{
    export_package, import_package, ConfigProfileInput, Error, ExportOptions, LocalMachineIdentity,
    MachineStore, MigrationKey, ProfileStore, SecretKind, SmPaths, Vault, SYNC_ENVELOPE_MAGIC,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// Helper: create two managed nodes sharing the same vault master key and
/// cluster key inside isolated temporary `SM_HOME` directories.
fn setup_two_nodes() -> (
    tempfile::TempDir,
    SmPaths,
    SmPaths,
    LocalMachineIdentity,
    LocalMachineIdentity,
    String,
    sm_core::MasterKey,
) {
    static TEST_KEYSTORE_DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let ks_dir = TEST_KEYSTORE_DIR.get_or_init(|| {
        let dir = tempdir().unwrap();
        std::env::set_var(sm_core::DEVICE_KEYSTORE_ENV, dir.path());
        dir
    });
    let _ = ks_dir;
    let base = tempdir().unwrap();
    let dir_a = base.path().join("node-a");
    let dir_b = base.path().join("node-b");
    let pkg = base.path().join("seed.smpkg");

    let paths_a = SmPaths::from_root(&dir_a);
    let paths_b = SmPaths::from_root(&dir_b);

    let password = "hub-test-vault-password".to_string();
    let out_a = Vault::new(paths_a.clone())
        .init_sharded(&password, "node-a", None, None)
        .unwrap();
    let mk = out_a.master_key.clone();

    let mig_key = MigrationKey::generate();
    export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
    import_package(&pkg, &paths_b, &mig_key).unwrap();

    let id_a = LocalMachineIdentity::load(&paths_a).unwrap();
    let id_b = LocalMachineIdentity::join_cluster(&paths_b, "node-b", &id_a.cluster_key).unwrap();

    (base, paths_a, paths_b, id_a, id_b, password, mk)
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
    let (base, paths_a, paths_b, id_a, id_b, _password, mk) = setup_two_nodes();
    let vault_a = Vault::new(paths_a.clone());
    let vault_b = Vault::new(paths_b.clone());

    let secret_alpha = "SUPER_SECRET_ALPHA_9999";
    let secret_beta = "SUPER_SECRET_BETA_8888";
    let memo_alpha = "UniqueAlphaMemoForZeroTrustCheck";
    let memo_beta = "UniqueBetaMemoForZeroTrustCheck";

    vault_a
        .set_with_description_and_master(
            &mk,
            "prod/db-pass",
            SecretKind::Password,
            secret_alpha.into(),
            Some(memo_alpha.into()),
        )
        .unwrap();
    vault_a
        .set_with_master(
            &mk,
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
            scope: None,
            expires_at: None,
        })
        .unwrap();

    vault_b
        .set_with_description_and_master(
            &mk,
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

    // No disk session exists; ciphertext sync via Hub succeeds without master key.
    assert!(!paths_b.session_file().exists());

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

    // Verify full convergence of secrets, values, memos, and profiles.
    assert_eq!(
        vault_a
            .get_with_master(&mk, "prod/api-token")
            .unwrap()
            .value(),
        secret_beta
    );
    assert_eq!(
        vault_b
            .get_with_master(&mk, "prod/db-pass")
            .unwrap()
            .value(),
        secret_alpha
    );
    assert_eq!(
        vault_b
            .describe("prod/db-pass")
            .unwrap()
            .description
            .as_deref(),
        Some(memo_alpha)
    );
    assert_eq!(
        vault_b
            .get_with_master(&mk, "temp/ephemeral")
            .unwrap()
            .value(),
        "will-be-deleted"
    );
    assert_eq!(
        ProfileStore::new(paths_a.clone()).list(None).unwrap(),
        ProfileStore::new(paths_b.clone()).list(None).unwrap()
    );

    // Tombstone deletion propagation: A deletes `temp/ephemeral`, syncs A -> Hub -> B.
    vault_a.rm_with_master(&mk, "temp/ephemeral").unwrap();
    sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    let rep_b2 = sync_via_hub(&paths_b, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_b2.merged.secrets_deleted, 1);
    assert!(matches!(
        vault_b.get_with_master(&mk, "temp/ephemeral"),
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
    let (base, paths_a, _paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();

    // Register node B in node A's trusted MachineStore to also verify local resolution.
    MachineStore::new(paths_a.clone())
        .upsert(
            id_b.to_machine_record(Some("Internal node B".into()), true)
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
    let (base, _paths_a, _paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();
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
    let (_base, _paths_a, _paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();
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

    // Accept node B's outbound tunnel connection as a compromised Hub that owns `hub_token`
    // (can pass outer v2 mutual auth + transport AEAD) but does NOT hold `cluster_key`.
    let (mut conn, _) = malicious_hub.accept().await.unwrap();
    let server_nonce = generate_challenge_nonce();
    write_frame(
        &mut conn,
        &HubChallengeFrame {
            version: HUB_PROTOCOL_VERSION,
            nonce_b64: encode_base64(&server_nonce),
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
    assert_eq!(auth.version, HUB_PROTOCOL_VERSION);
    assert_eq!(auth.role, HubClientRole::Tunnel);
    let client_nonce: [u8; 32] = decode_base64(&auth.client_nonce_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let cluster_ns = auth.cluster_id.as_deref().unwrap_or("default");
    assert!(verify_hub_client_auth_v2_mac(
        &token,
        &server_nonce,
        &client_nonce,
        auth.role.as_str(),
        &auth.machine_id,
        auth.machine_name.as_deref(),
        auth.platform.as_deref(),
        cluster_ns,
        &auth.mac_b64
    ));
    let server_mac_b64 = compute_hub_server_auth_v2_mac_b64(
        &token,
        &server_nonce,
        &client_nonce,
        auth.role.as_str(),
        &auth.machine_id,
        cluster_ns,
    )
    .unwrap();
    write_frame(
        &mut conn,
        &HubAuthResultFrame {
            ok: true,
            error_code: None,
            error: None,
            server_mac_b64: Some(server_mac_b64),
        },
        MAX_AUTH_FRAME_BYTES,
    )
    .await
    .unwrap();
    let mut transport = HubEncryptedTransport::new(
        conn,
        HubTransportSide::Server,
        derive_hub_session_keys(&token, &server_nonce, &client_nonce),
    );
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
    transport
        .write_frame(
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
    let reply1: TunnelToHubFrame = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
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
    transport
        .write_frame(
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
    let reply2: TunnelToHubFrame = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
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
    transport
        .write_frame(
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
    let reply3: TunnelToHubFrame = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reply3, TunnelToHubFrame::RelayResponse { .. }));
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    // Attack 3: Compromised Hub replays the exact same valid frame -> rejected by replay guard!
    transport
        .write_frame(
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
    let reply4: TunnelToHubFrame = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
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
    drop(transport);
    drop(malicious_hub);

    // --- Part B: Compromised Hub reflects A's own request frame back as a forged response ---
    let reflect_hub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reflect_addr = format!("tcp://{}", reflect_hub.local_addr().unwrap());
    let tok_for_srv = token.clone();
    let id_b_for_srv = id_b.machine_id.clone();

    let srv_task = tokio::spawn(async move {
        let (mut stream, _) = reflect_hub.accept().await.unwrap();
        let server_nonce = generate_challenge_nonce();
        write_frame(
            &mut stream,
            &HubChallengeFrame {
                version: HUB_PROTOCOL_VERSION,
                nonce_b64: encode_base64(&server_nonce),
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
        let client_nonce: [u8; 32] = decode_base64(&auth.client_nonce_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let cluster_ns = auth.cluster_id.as_deref().unwrap_or("default");
        assert!(verify_hub_client_auth_v2_mac(
            &tok_for_srv,
            &server_nonce,
            &client_nonce,
            auth.role.as_str(),
            &auth.machine_id,
            auth.machine_name.as_deref(),
            auth.platform.as_deref(),
            cluster_ns,
            &auth.mac_b64
        ));
        let server_mac_b64 = compute_hub_server_auth_v2_mac_b64(
            &tok_for_srv,
            &server_nonce,
            &client_nonce,
            auth.role.as_str(),
            &auth.machine_id,
            cluster_ns,
        )
        .unwrap();
        write_frame(
            &mut stream,
            &HubAuthResultFrame {
                ok: true,
                error_code: None,
                error: None,
                server_mac_b64: Some(server_mac_b64),
            },
            MAX_AUTH_FRAME_BYTES,
        )
        .await
        .unwrap();
        let mut srv_transport = HubEncryptedTransport::new(
            stream,
            HubTransportSide::Server,
            derive_hub_session_keys(&tok_for_srv, &server_nonce, &client_nonce),
        );

        // call_peer_via_hub MUST send RelayRpc directly without querying untrusted ListOnline!
        let req: HubRequest = srv_transport
            .read_frame(MAX_HUB_FRAME_BYTES)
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
            srv_transport
                .write_frame(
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
    let server_nonce: [u8; 32] = decode_base64(&challenge.nonce_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let client_nonce = generate_challenge_nonce();
    let mac = compute_hub_client_auth_v2_mac_b64(
        &token,
        &server_nonce,
        &client_nonce,
        HubClientRole::Tunnel.as_str(),
        &sample_id.machine_id,
        Some("legit-name"),
        Some("macos"),
        &sample_cid,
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
            client_nonce_b64: encode_base64(&client_nonce),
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
    assert!(
        auth_res.server_mac_b64.is_none(),
        "failed auth must never leak a server_mac_b64"
    );

    // 2. Two distinct clusters sharing the same Hub must have isolated online lists & blind bundles.
    let paths_c1 = SmPaths::from_root(tmp.path().join("cluster-1"));
    let paths_c2 = SmPaths::from_root(tmp.path().join("cluster-2"));
    std::env::set_var(sm_core::DEVICE_KEYSTORE_ENV, tmp.path().join("keystore"));
    Vault::new(paths_c1.clone())
        .init_sharded("c1-pass", "node-c1", None, None)
        .unwrap();
    Vault::new(paths_c2.clone())
        .init_sharded("c2-pass", "node-c2", None, None)
        .unwrap();
    let id_c1 = LocalMachineIdentity::load(&paths_c1).unwrap();
    let id_c2 = LocalMachineIdentity::load(&paths_c2).unwrap();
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

/// Read one raw length-prefixed wire frame `[u32 be len][body]` returning `Ok(None)` on clean EOF.
async fn read_raw_wire_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let n = reader.read(&mut len_buf[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated frame length",
            ));
        }
        got += n;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Write one raw length-prefixed wire frame `[u32 be len][body]`.
async fn write_raw_wire_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
) -> std::io::Result<()> {
    let len = u32::try_from(body.len()).expect("frame fits u32");
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(body).await?;
    writer.flush().await
}

#[derive(Clone, Copy, Debug)]
enum ProxyTamperMode {
    /// Pure passive wire recorder (no bit modification).
    RecordOnly,
    /// Flip 1 bit in the N-th (1-indexed) encrypted frame across the whole session (both directions).
    FlipGlobalEncryptedFrame(usize),
    /// Flip 1 bit in the N-th (1-indexed) C2S encrypted frame.
    FlipC2sEncryptedFrame(usize),
}

struct WireRecorderProxy {
    proxy_addr: String,
    post_handshake_wire: Arc<Mutex<Vec<u8>>>,
    post_handshake_frames: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl WireRecorderProxy {
    async fn spawn(upstream_addr: std::net::SocketAddr, tamper: ProxyTamperMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = format!("tcp://{}", listener.local_addr().unwrap());
        let post_handshake_wire = Arc::new(Mutex::new(Vec::<u8>::new()));
        let post_handshake_frames = Arc::new(AtomicUsize::new(0));
        let wire_ref = Arc::clone(&post_handshake_wire);
        let frames_ref = Arc::clone(&post_handshake_frames);

        let task = tokio::spawn(async move {
            while let Ok((client_stream, _)) = listener.accept().await {
                let Ok(server_stream) = TcpStream::connect(upstream_addr).await else {
                    break;
                };
                let wire_c2s = Arc::clone(&wire_ref);
                let wire_s2c = Arc::clone(&wire_ref);
                let frames_c2s = Arc::clone(&frames_ref);
                let frames_s2c = Arc::clone(&frames_ref);
                let session_global_enc = Arc::new(AtomicUsize::new(0));
                let session_global_c2s = Arc::clone(&session_global_enc);
                let session_global_s2c = Arc::clone(&session_global_enc);

                tokio::spawn(async move {
                    let (mut c_r, mut c_w) = client_stream.into_split();
                    let (mut s_r, mut s_w) = server_stream.into_split();

                    let c2s = tokio::spawn(async move {
                        let mut frame_idx = 0usize;
                        while let Ok(Some(mut body)) = read_raw_wire_frame(&mut c_r).await {
                            frame_idx += 1;
                            // Frame 1 (C2S) is plaintext HubAuthFrame; frame 2+ are encrypted frames.
                            if frame_idx >= 2 {
                                let c2s_enc_idx = frame_idx - 1;
                                let global_idx =
                                    session_global_c2s.fetch_add(1, Ordering::SeqCst) + 1;
                                frames_c2s.fetch_add(1, Ordering::SeqCst);
                                wire_c2s.lock().await.extend_from_slice(&body);
                                let should_flip = match tamper {
                                    ProxyTamperMode::FlipGlobalEncryptedFrame(n) => global_idx == n,
                                    ProxyTamperMode::FlipC2sEncryptedFrame(n) => c2s_enc_idx == n,
                                    ProxyTamperMode::RecordOnly => false,
                                };
                                if should_flip && !body.is_empty() {
                                    let pos = body.len() - 1;
                                    body[pos] ^= 0x01;
                                }
                            }
                            if write_raw_wire_frame(&mut s_w, &body).await.is_err() {
                                break;
                            }
                        }
                        let _ = s_w.shutdown().await;
                    });

                    let s2c = tokio::spawn(async move {
                        let mut frame_idx = 0usize;
                        while let Ok(Some(mut body)) = read_raw_wire_frame(&mut s_r).await {
                            frame_idx += 1;
                            // Frame 1 (S2C) = HubChallengeFrame, Frame 2 (S2C) = HubAuthResultFrame;
                            // Frame 3+ are encrypted frames.
                            if frame_idx >= 3 {
                                let global_idx =
                                    session_global_s2c.fetch_add(1, Ordering::SeqCst) + 1;
                                frames_s2c.fetch_add(1, Ordering::SeqCst);
                                wire_s2c.lock().await.extend_from_slice(&body);
                                if let ProxyTamperMode::FlipGlobalEncryptedFrame(n) = tamper {
                                    if global_idx == n && !body.is_empty() {
                                        let pos = body.len() - 1;
                                        body[pos] ^= 0x01;
                                    }
                                }
                            }
                            if write_raw_wire_frame(&mut c_w, &body).await.is_err() {
                                break;
                            }
                        }
                        let _ = c_w.shutdown().await;
                    });

                    let _ = tokio::join!(c2s, s2c);
                });
            }
        });

        Self {
            proxy_addr,
            post_handshake_wire,
            post_handshake_frames,
            task,
        }
    }

    fn shutdown(self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn rogue_hub_server_mutual_auth_rejection() {
    let (_base, paths_a, _paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();
    let real_token = HubAuthToken::generate();
    let rogue_token = HubAuthToken::generate();

    // Helper: spawn a fake Hub server that sends a valid HubChallengeFrame, accepts
    // HubAuthFrame, and responds `{ ok: true }` with either missing or forged `server_mac_b64`,
    // then asserts the client immediately disconnects without sending any business frame.
    async fn run_rogue_case(
        forge_mac: Option<HubAuthToken>,
        paths_a: &SmPaths,
        real_token: &HubAuthToken,
        id_a: &LocalMachineIdentity,
        id_b_id: &str,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("tcp://{}", listener.local_addr().unwrap());
        let business_frames_received = Arc::new(AtomicUsize::new(0));
        let received_clone = Arc::clone(&business_frames_received);

        let srv = tokio::spawn(async move {
            // Serve 3 sequential client attempts: hub_list_online, sync_via_hub, call_peer_via_hub.
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let server_nonce = generate_challenge_nonce();
                write_frame(
                    &mut stream,
                    &HubChallengeFrame {
                        version: HUB_PROTOCOL_VERSION,
                        nonce_b64: encode_base64(&server_nonce),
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
                let client_nonce: [u8; 32] = decode_base64(&auth.client_nonce_b64)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let cluster_ns = auth.cluster_id.as_deref().unwrap_or("default");

                let bogus_server_mac = forge_mac.as_ref().map(|wrong_tok| {
                    compute_hub_server_auth_v2_mac_b64(
                        wrong_tok,
                        &server_nonce,
                        &client_nonce,
                        auth.role.as_str(),
                        &auth.machine_id,
                        cluster_ns,
                    )
                    .unwrap()
                });

                write_frame(
                    &mut stream,
                    &HubAuthResultFrame {
                        ok: true,
                        error_code: None,
                        error: None,
                        server_mac_b64: bogus_server_mac,
                    },
                    MAX_AUTH_FRAME_BYTES,
                )
                .await
                .unwrap();

                // Verify client immediately drops the TCP connection and transmits ZERO business bytes.
                let mut probe = [0u8; 16];
                let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut probe))
                    .await
                    .expect("client must disconnect promptly after rogue auth")
                    .unwrap_or(0);
                if n > 0 {
                    received_clone.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let err_list = hub_list_online(&addr, real_token, &id_a.machine_id, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err_list.downcast_ref::<HubClientError>(),
                Some(HubClientError::AuthFailed(msg)) if msg.contains("mutual authentication")
            ),
            "hub_list_online must reject rogue Hub with mutual auth AuthFailed, got: {err_list:#}"
        );

        let err_sync = sync_via_hub(paths_a, &addr, real_token).await.unwrap_err();
        assert!(
            matches!(
                err_sync.downcast_ref::<HubClientError>(),
                Some(HubClientError::AuthFailed(msg)) if msg.contains("mutual authentication")
            ),
            "sync_via_hub must reject rogue Hub with mutual auth AuthFailed, got: {err_sync:#}"
        );

        let err_call = call_peer_via_hub(
            &addr,
            real_token,
            id_a,
            id_b_id,
            &json!({"op": "never-send"}),
            3_000,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err_call.downcast_ref::<HubClientError>(),
                Some(HubClientError::AuthFailed(msg)) if msg.contains("mutual authentication")
            ),
            "call_peer_via_hub must reject rogue Hub with mutual auth AuthFailed, got: {err_call:#}"
        );

        srv.await.unwrap();
        assert_eq!(
            business_frames_received.load(Ordering::SeqCst),
            0,
            "client must NEVER send any business frame to a Hub that fails mutual authentication"
        );
    }

    // Case 1: Missing `server_mac_b64` in `{ ok: true }`.
    run_rogue_case(None, &paths_a, &real_token, &id_a, &id_b.machine_id).await;

    // Case 2: Forged `server_mac_b64` computed with wrong token.
    run_rogue_case(
        Some(rogue_token),
        &paths_a,
        &real_token,
        &id_a,
        &id_b.machine_id,
    )
    .await;
}

#[tokio::test]
async fn wire_level_full_encryption_and_mitm_bitflip_detection() {
    let (base, paths_a, paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();
    let token = HubAuthToken::generate();
    let hub_dir = base.path().join("hub-wire-enc");
    let server = HubServer::bind(HubServerConfig::new("127.0.0.1:0", &hub_dir, token.clone()))
        .await
        .unwrap();
    let upstream_addr = server.local_addr();
    let hub_handle = server.spawn();

    // Start transparent wire-recording proxy between all clients/tunnels and the real Hub.
    let recorder = WireRecorderProxy::spawn(upstream_addr, ProxyTamperMode::RecordOnly).await;
    let proxy_addr = recorder.proxy_addr.clone();

    let handler: HubTunnelHandler = Arc::new(|from, req| {
        Box::pin(async move {
            json!({
                "ok": true,
                "executed_by": "node-b-secret-marker",
                "from": from,
                "echo": req,
            })
        })
    });
    let mut tunnel_b =
        spawn_hub_tunnel_worker(proxy_addr.clone(), token.clone(), id_b.clone(), handler);
    tunnel_b
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Run sync_via_hub, hub_list_online, and call_peer_via_hub completely through the proxy.
    let rep_a = sync_via_hub(&paths_a, &proxy_addr, &token).await.unwrap();
    assert!(rep_a.pushed_bytes > SYNC_ENVELOPE_MAGIC.len());
    let rep_b = sync_via_hub(&paths_b, &proxy_addr, &token).await.unwrap();
    assert_eq!(rep_b.pulled_peers, 1);

    let cluster_id = derive_cluster_id(&id_a.cluster_key_bytes().unwrap());
    let online = hub_list_online(&proxy_addr, &token, &id_a.machine_id, Some(&cluster_id))
        .await
        .unwrap();
    assert_eq!(online.len(), 1);
    assert_eq!(online[0].machine_id, id_b.machine_id);

    let rpc_resp = call_peer_via_hub(
        &proxy_addr,
        &token,
        &id_a,
        &id_b.machine_id,
        &json!({"op": "secret_probe_action", "target_alias": "node-b"}),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(rpc_resp["ok"], true);
    assert_eq!(rpc_resp["executed_by"], "node-b-secret-marker");

    // Inspect every single post-handshake wire byte captured across sync, list_online, and relay_rpc.
    let captured = recorder.post_handshake_wire.lock().await.clone();
    assert!(
        recorder.post_handshake_frames.load(Ordering::SeqCst) >= 8,
        "expected at least 8 encrypted post-handshake frames recorded through proxy"
    );
    assert!(!captured.is_empty());

    let forbidden_wire_markers = [
        "ListOnline",
        "list_online",
        "SyncPut",
        "sync_put",
        "SyncPullAll",
        "sync_pull_all",
        "SyncPrune",
        "sync_prune",
        "RelayRpc",
        "relay_rpc",
        "node-b",
        "node-b-secret-marker",
        "secret_probe_action",
        &id_a.machine_id,
        &id_b.machine_id,
        "SMSYNC1",
        "SME2EE1",
    ];
    for marker in forbidden_wire_markers {
        assert!(
            !contains_subslice(&captured, marker.as_bytes()),
            "post-handshake TCP wire bytes leaked plaintext marker '{marker}'"
        );
    }

    tunnel_b.shutdown().await.unwrap();
    recorder.shutdown();

    // MITM Test A: Flip 1 bit in the 2nd post-handshake encrypted frame (S2C response to SyncPullAll).
    // Client AEAD must immediately detect tampering and abort with AuthFailed!
    let mitm_s2c =
        WireRecorderProxy::spawn(upstream_addr, ProxyTamperMode::FlipGlobalEncryptedFrame(2)).await;
    let err_s2c = sync_via_hub(&paths_a, &mitm_s2c.proxy_addr, &token)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_s2c.downcast_ref::<HubClientError>(),
            Some(HubClientError::AuthFailed(_))
        ),
        "client AEAD must reject 1-bit tampered 2nd encrypted frame with AuthFailed, got: {err_s2c:#}"
    );
    mitm_s2c.shutdown();

    // MITM Test B: Flip 1 bit in the 2nd C2S encrypted frame (SyncPut sent from client to server).
    // Server AEAD must immediately detect tampering and drop the TCP connection without returning Ok!
    let mitm_c2s =
        WireRecorderProxy::spawn(upstream_addr, ProxyTamperMode::FlipC2sEncryptedFrame(2)).await;
    let err_c2s = sync_via_hub(&paths_a, &mitm_c2s.proxy_addr, &token)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_c2s.downcast_ref::<HubClientError>(),
            Some(HubClientError::Protocol(_) | HubClientError::AuthFailed(_))
        ),
        "server AEAD must reject 1-bit tampered 2nd C2S encrypted frame and close connection, got: {err_c2s:#}"
    );
    mitm_c2s.shutdown();

    hub_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn hub_blind_storage_gc_prunes_retired_machine_zombie_bundles() {
    let (base, paths_a, paths_b, id_a, id_b, _password, _mk) = setup_two_nodes();
    let token = HubAuthToken::generate();
    let hub_dir = base.path().join("hub-gc");
    let server = HubServer::bind(HubServerConfig::new("127.0.0.1:0", &hub_dir, token.clone()))
        .await
        .unwrap();
    let hub_addr = format!("tcp://{}", server.local_addr());
    let hub_handle = server.spawn();

    // Register both machines in shared MachineStore and sync both to Hub.
    MachineStore::new(paths_a.clone())
        .upsert(id_a.to_machine_record(None, true).unwrap())
        .unwrap();
    MachineStore::new(paths_b.clone())
        .upsert(id_b.to_machine_record(None, true).unwrap())
        .unwrap();

    sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    sync_via_hub(&paths_b, &hub_addr, &token).await.unwrap();
    let rep_a_converged = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert!(rep_a_converged.pruned_bundles.is_empty());

    let cluster_id = derive_cluster_id(&id_a.cluster_key_bytes().unwrap());
    let bundles_dir = hub_dir.join("bundles").join(&cluster_id);
    let bundle_a = bundles_dir.join(format!("{}.smsync", id_a.machine_id));
    let bundle_b = bundles_dir.join(format!("{}.smsync", id_b.machine_id));
    assert!(bundle_a.is_file());
    assert!(bundle_b.is_file());

    // While node-b still has an active reverse tunnel, retiring it on node-a must NOT prune
    // its bundle until node-b actually disconnects.
    let handler: HubTunnelHandler = Arc::new(|_from, _req| Box::pin(async { json!({"ok": true}) }));
    let mut tunnel_b =
        spawn_hub_tunnel_worker(hub_addr.clone(), token.clone(), id_b.clone(), handler);
    tunnel_b
        .wait_connected(Duration::from_secs(5))
        .await
        .unwrap();

    // Retire node-b on node-a (removes MachineRecord and records SyncItemKind::Machine tombstone).
    MachineStore::new(paths_a.clone())
        .remove(&id_b.machine_id)
        .unwrap();

    let rep_while_online = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert!(
        rep_while_online.pruned_bundles.is_empty(),
        "Hub must not prune bundle of a machine with an active online tunnel"
    );
    assert!(
        bundle_b.is_file(),
        "online machine bundle must remain on disk"
    );

    // Disconnect node-b and wait until Hub unregisters its tunnel.
    tunnel_b.shutdown().await.unwrap();
    for _ in 0..40 {
        let online = hub_list_online(&hub_addr, &token, &id_a.machine_id, Some(&cluster_id))
            .await
            .unwrap();
        if !online.iter().any(|p| p.machine_id == id_b.machine_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Now node-a syncs again: zombie bundle for retired & offline node-b is automatically pruned!
    let rep_gc = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert_eq!(rep_gc.pruned_bundles, vec![id_b.machine_id.clone()]);
    assert!(
        !bundle_b.exists(),
        "retired node-b zombie bundle must be physically deleted from Hub disk"
    );
    assert!(
        bundle_a.is_file(),
        "live node-a bundle must remain intact on Hub disk"
    );

    // Subsequent sync is idempotent and prunes nothing further.
    let rep_after = sync_via_hub(&paths_a, &hub_addr, &token).await.unwrap();
    assert!(rep_after.pruned_bundles.is_empty());

    // Direct protocol-level server guard checks for SyncPrune:
    // (a) self machine_id is never pruned; (b) invalid machine_id / path traversal is rejected.
    let mut raw = TcpStream::connect(hub_handle.local_addr()).await.unwrap();
    let challenge: HubChallengeFrame = read_frame(&mut raw, MAX_AUTH_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    let server_nonce: [u8; 32] = decode_base64(&challenge.nonce_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let client_nonce = generate_challenge_nonce();
    let mac = compute_hub_client_auth_v2_mac_b64(
        &token,
        &server_nonce,
        &client_nonce,
        HubClientRole::Client.as_str(),
        &id_a.machine_id,
        None,
        None,
        &cluster_id,
    )
    .unwrap();
    write_frame(
        &mut raw,
        &HubAuthFrame {
            version: HUB_PROTOCOL_VERSION,
            role: HubClientRole::Client,
            machine_id: id_a.machine_id.clone(),
            machine_name: None,
            platform: None,
            cluster_id: Some(cluster_id.clone()),
            client_nonce_b64: encode_base64(&client_nonce),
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
    assert!(auth_res.ok);
    let mut transport = HubEncryptedTransport::new(
        raw,
        HubTransportSide::Client,
        derive_hub_session_keys(&token, &server_nonce, &client_nonce),
    );

    // Attempting to prune self must return empty pruned list and keep bundle_a intact.
    transport
        .write_frame(
            &HubRequest::SyncPrune {
                machine_ids: vec![id_a.machine_id.clone()],
            },
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap();
    let self_resp: HubResponse = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            self_resp,
            HubResponse::SyncPruneAck { ref pruned_machine_ids } if pruned_machine_ids.is_empty()
        ),
        "self prune must not delete caller's own bundle: {self_resp:?}"
    );
    assert!(bundle_a.is_file());

    // Attempting path traversal in SyncPrune must return InvalidRequest.
    transport
        .write_frame(
            &HubRequest::SyncPrune {
                machine_ids: vec!["../escape".into()],
            },
            MAX_HUB_FRAME_BYTES,
        )
        .await
        .unwrap();
    let bad_resp: HubResponse = transport
        .read_frame(MAX_HUB_FRAME_BYTES)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            bad_resp,
            HubResponse::Error {
                code: HubErrorCode::InvalidRequest,
                ..
            }
        ),
        "path traversal machine_id must be rejected: {bad_resp:?}"
    );

    hub_handle.shutdown().await.unwrap();
}
