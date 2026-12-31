//! End-to-end CLI ↔ Real Daemon ↔ Loopback Mock Server integration tests for
//! Phase A Text Send mutations: `create`, `edit`, `remove-password`, `delete`,
//! Rule 11 Zero-Argv guards, deletion window bounds, `--yes` / `y/N` confirmation,
//! and `Server Capability Matrix` (`bitwarden-send`) gating (omawarden/omawarden#56).

use omawarden_engine::crypto::{derive_master_key, KdfType, SymmetricCryptoKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::{fs::PermissionsExt, net::UnixStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct DaemonGuard(Child);
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ipc(socket: &Path, request: Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(s) => break s,
            Err(e)
                if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound =>
            {
                assert!(
                    Instant::now() < deadline,
                    "daemon socket not ready after 5s"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    writeln!(stream, "{request}").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid reply {line:?}: {e}"))
}

fn write_executable(path: &Path, body: &str) {
    let mut f = fs::File::create(path).unwrap();
    f.write_all(body.as_bytes()).unwrap();
    drop(f);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn read_http_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let first_line = header_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let content_len: usize = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    (method, path, body)
}

struct MockSendServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    captured_requests: Arc<Mutex<Vec<(String, String, Value)>>>,
}

impl Drop for MockSendServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_send_server(bitwarden_send_enabled: bool) -> MockSendServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let captured = Arc::new(Mutex::new(Vec::<(String, String, Value)>::new()));
    let captured_bg = Arc::clone(&captured);
    let store: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new(HashMap::new()));
    let seq = Arc::new(AtomicUsize::new(1));

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let (method, path, body_bytes) = read_http_request(&mut stream);
                    let req_json: Value =
                        serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                    captured_bg.lock().unwrap().push((
                        method.clone(),
                        path.clone(),
                        req_json.clone(),
                    ));

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/api/config") => (
                            "200 OK",
                            serde_json::to_string(&json!({
                                "version": "2026.1.0",
                                "featureStates": { "bitwarden-send": bitwarden_send_enabled }
                            }))
                            .unwrap(),
                        ),
                        ("GET", "/api/version") => ("200 OK", "\"2026.1.0\"".to_string()),
                        ("GET", "/api/sync") => {
                            let sends: Vec<Value> =
                                store.lock().unwrap().values().cloned().collect();
                            (
                                "200 OK",
                                serde_json::to_string(&json!({
                                    "profile": {
                                        "id": "user-send-write",
                                        "email": "send-write@example.invalid",
                                        "organizations": []
                                    },
                                    "folders": [],
                                    "collections": [],
                                    "ciphers": [],
                                    "sends": sends
                                }))
                                .unwrap(),
                            )
                        }
                        ("POST", "/api/sends") => {
                            let n = seq.fetch_add(1, Ordering::SeqCst);
                            let id = format!("send-uuid-{n}");
                            let access_id = format!("access-{n}");
                            let mut saved = req_json.clone();
                            saved["id"] = json!(id);
                            saved["accessId"] = json!(access_id);
                            saved["accessCount"] = json!(0);
                            saved["revisionDate"] = json!("2026-12-23T05:00:00Z");
                            store.lock().unwrap().insert(id, saved.clone());
                            ("200 OK", serde_json::to_string(&saved).unwrap())
                        }
                        ("PUT", p)
                            if p.starts_with("/api/sends/") && p.ends_with("/remove-password") =>
                        {
                            let id = p
                                .trim_start_matches("/api/sends/")
                                .trim_end_matches("/remove-password")
                                .to_string();
                            let mut guard = store.lock().unwrap();
                            if let Some(existing) = guard.get_mut(&id) {
                                existing["password"] = Value::Null;
                                existing["revisionDate"] = json!("2026-12-23T05:02:00Z");
                                ("200 OK", serde_json::to_string(existing).unwrap())
                            } else {
                                ("404 Not Found", "{\"message\":\"Not found\"}".to_string())
                            }
                        }
                        ("PUT", p) if p.starts_with("/api/sends/") => {
                            let id = p.trim_start_matches("/api/sends/").to_string();
                            let mut guard = store.lock().unwrap();
                            if let Some(existing) = guard.get(&id).cloned() {
                                let mut updated = req_json.clone();
                                updated["id"] = json!(id);
                                updated["accessId"] = existing["accessId"].clone();
                                updated["accessCount"] = existing["accessCount"].clone();
                                // Bitwarden preserves existing password when PUT sends password: null
                                if updated["password"].is_null() {
                                    updated["password"] = existing["password"].clone();
                                }
                                updated["revisionDate"] = json!("2026-12-23T05:01:00Z");
                                guard.insert(id, updated.clone());
                                ("200 OK", serde_json::to_string(&updated).unwrap())
                            } else {
                                ("404 Not Found", "{\"message\":\"Not found\"}".to_string())
                            }
                        }
                        ("DELETE", p) if p.starts_with("/api/sends/") => {
                            let id = p.trim_start_matches("/api/sends/").to_string();
                            let removed = store.lock().unwrap().remove(&id).is_some();
                            if removed {
                                ("200 OK", String::new())
                            } else {
                                ("404 Not Found", "{\"message\":\"Not found\"}".to_string())
                            }
                        }
                        _ => ("404 Not Found", "{}".to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    MockSendServer {
        base_url,
        stop,
        handle: Some(handle),
        captured_requests: captured,
    }
}

struct TestSendWriteEnv {
    temp: tempfile::TempDir,
    _daemon: DaemonGuard,
    server: MockSendServer,
}

impl TestSendWriteEnv {
    fn new(bitwarden_send_enabled: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let email = "send-write@example.invalid";
        let password = "send-write-master-pw";
        let master =
            derive_master_key(email, password, KdfType::Pbkdf2Sha256, 100_000, None, None).unwrap();
        let stretched = SymmetricCryptoKey::from_master_key(master.as_slice());
        let enc_user_key = stretched.encrypt(&[0x44; 64]).unwrap();

        let server = spawn_mock_send_server(bitwarden_send_enabled);
        let base_url = server.base_url.clone();

        write_executable(
            &dir.join("secret-tool"),
            "#!/bin/sh\ncase \"$*\" in\nlookup*'kind access_token'*) echo eyJhbGciOiJub25lIn0.eyJleHAiOjQxMDI0NDQ4MDB9.;;\nstore*) /bin/cat >/dev/null;;\nclear*|search*) exit 0;;\n*) exit 1;;\nesac\n",
        );

        fs::write(
            dir.join("config.json"),
            serde_json::to_string_pretty(&json!({
                "server_url": base_url,
                "email": email,
                "auto_lock_minutes": 15,
                "clipboard_clear_seconds": 30
            }))
            .unwrap(),
        )
        .unwrap();

        fs::write(
            dir.join("data.json"),
            serde_json::to_string_pretty(&json!({
                "server_url": base_url,
                "user_email": email,
                "user_id": "user-send-write",
                "credential_id": "fedcba9876543210fedcba9876543210",
                "kdf": 0,
                "kdf_iterations": 100000,
                "enc_user_key": enc_user_key,
                "folders": [],
                "organizations": [],
                "collections": [],
                "ciphers": [],
                "sends": []
            }))
            .unwrap(),
        )
        .unwrap();

        let daemon_child = Command::new(env!("CARGO_BIN_EXE_omawarden"))
            .arg("daemon")
            .env_clear()
            .env("HOME", dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("XDG_RUNTIME_DIR", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon");

        let env = Self {
            temp,
            _daemon: DaemonGuard(daemon_child),
            server,
        };

        let sock = env.temp.path().join("omawarden.sock");
        let ping = ipc(&sock, json!({ "action": "ping" }));
        assert_eq!(ping["ok"], true);
        let unlock = ipc(&sock, json!({ "action": "unlock", "password": password }));
        assert_eq!(unlock["ok"], true, "unlock failed: {unlock}");

        env
    }

    fn cli(&self, args: &[&str], stdin_data: Option<&str>, extra_env: &[(&str, &str)]) -> Output {
        let dir = self.temp.path();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_omawarden"));
        cmd.args(args)
            .env_clear()
            .env("HOME", dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("XDG_RUNTIME_DIR", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn omawarden cli");
        if let Some(input) = stdin_data {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
        }
        child.wait_with_output().expect("wait omawarden cli")
    }
}

#[test]
fn text_send_full_lifecycle_with_in_place_cache_reconciliation() {
    let env = TestSendWriteEnv::new(true);
    let pw_file = env.temp.path().join("send-pw.txt");
    fs::write(&pw_file, "s3cret-send-pw\n").unwrap();

    // 1. Create Text Send via --stdin + --password-file
    let create = env.cli(
        &[
            "send",
            "create",
            "--name",
            "API Key Share",
            "--stdin",
            "--password-file",
            pw_file.to_str().unwrap(),
            "--notes",
            "for alice only",
            "--hidden",
            "--delete-in",
            "14d",
            "--max-access-count",
            "3",
            "--hide-email",
            "--json",
        ],
        Some("sk-live-secret-12345"),
        &[],
    );
    assert!(
        create.status.success(),
        "create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let create_val: Value = serde_json::from_slice(&create.stdout).unwrap();
    assert_eq!(create_val["ok"], true);
    assert_eq!(create_val["outcome"], "saved");
    assert_eq!(create_val["send"]["name"], "API Key Share");
    assert_eq!(create_val["send"]["text"]["text"], "sk-live-secret-12345");
    assert_eq!(create_val["send"]["text"]["hidden"], true);
    assert_eq!(create_val["send"]["notes"], "for alice only");
    assert_eq!(create_val["send"]["has_password"], true);
    assert_eq!(create_val["send"]["max_access_count"], 3);
    assert_eq!(create_val["send"]["hide_email"], true);
    let original_url = create_val["send"]["share_url"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(original_url.contains("/#/send/access-1/"));

    // Verify wire payload had zero plaintext secrets
    {
        let reqs = env.server.captured_requests.lock().unwrap();
        let (_, _, post_body) = reqs
            .iter()
            .find(|(m, p, _)| m == "POST" && p == "/api/sends")
            .expect("POST /api/sends must be sent");
        let wire = post_body.to_string();
        assert!(!wire.contains("sk-live-secret-12345"));
        assert!(!wire.contains("s3cret-send-pw"));
        assert!(!wire.contains("for alice only"));
        assert!(!wire.contains("API Key Share"));
    }

    // 2. Immediately visible in `send list` and `send get` without `/api/sync`
    let list = env.cli(&["send", "list", "--json"], None, &[]);
    assert!(list.status.success());
    let list_val: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_val["sends"].as_array().unwrap().len(), 1);
    assert_eq!(list_val["sends"][0]["name"], "API Key Share");

    let get_after_create = env.cli(
        &["send", "get", "API Key Share", "--field", "text"],
        None,
        &[],
    );
    assert!(get_after_create.status.success());
    assert_eq!(
        String::from_utf8_lossy(&get_after_create.stdout),
        "sk-live-secret-12345\n"
    );

    // 3. Edit name, text (via --text-file), and disabled while preserving key & password
    let text_file = env.temp.path().join("updated-text.txt");
    fs::write(&text_file, "sk-live-rotated-67890").unwrap();
    let edit = env.cli(
        &[
            "send",
            "edit",
            "API Key Share",
            "--name",
            "API Key v2",
            "--text-file",
            text_file.to_str().unwrap(),
            "--disabled",
            "true",
            "--json",
        ],
        None,
        &[],
    );
    assert!(
        edit.status.success(),
        "edit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&edit.stdout),
        String::from_utf8_lossy(&edit.stderr)
    );
    let edit_val: Value = serde_json::from_slice(&edit.stdout).unwrap();
    assert_eq!(edit_val["ok"], true);
    assert_eq!(edit_val["send"]["name"], "API Key v2");
    assert_eq!(edit_val["send"]["text"]["text"], "sk-live-rotated-67890");
    assert_eq!(edit_val["send"]["disabled"], true);
    assert_eq!(edit_val["send"]["has_password"], true);
    assert_eq!(
        edit_val["send"]["share_url"].as_str().unwrap(),
        original_url,
        "editing a Send must preserve its share URL"
    );

    let get_after_edit = env.cli(&["send", "get", "API Key v2", "--field", "text"], None, &[]);
    assert!(get_after_edit.status.success());
    assert_eq!(
        String::from_utf8_lossy(&get_after_edit.stdout),
        "sk-live-rotated-67890\n"
    );

    // 4. `remove-password` requires --yes in --json mode, then succeeds with --yes
    let rm_pw_no_yes = env.cli(
        &["send", "remove-password", "API Key v2", "--json"],
        None,
        &[],
    );
    assert!(!rm_pw_no_yes.status.success());

    let rm_pw = env.cli(
        &["send", "remove-password", "API Key v2", "--yes", "--json"],
        None,
        &[],
    );
    assert!(rm_pw.status.success());
    let rm_pw_val: Value = serde_json::from_slice(&rm_pw.stdout).unwrap();
    assert_eq!(rm_pw_val["ok"], true);
    assert_eq!(rm_pw_val["send"]["has_password"], false);

    // 5. `delete` fails closed without --yes in non-interactive mode, respects `n` in prompt, and succeeds on `y`
    let del_no_yes = env.cli(&["send", "delete", "API Key v2", "--json"], None, &[]);
    assert!(!del_no_yes.status.success());

    let del_cancel = env.cli(
        &["send", "rm", "API Key v2"],
        Some("n\n"),
        &[("OMA_FORCE_PROMPT", "1")],
    );
    assert!(!del_cancel.status.success());

    let del_ok = env.cli(
        &["send", "rm", "API Key v2"],
        Some("y\n"),
        &[("OMA_FORCE_PROMPT", "1")],
    );
    assert!(
        del_ok.status.success(),
        "delete with y failed: stderr={}",
        String::from_utf8_lossy(&del_ok.stderr)
    );

    // Cache immediately reflects deletion
    let list_after = env.cli(&["send", "list", "--json"], None, &[]);
    let list_after_val: Value = serde_json::from_slice(&list_after.stdout).unwrap();
    assert_eq!(list_after_val["sends"].as_array().unwrap().len(), 0);

    // 6. Rule 9: locked daemon directly rejects all 4 Send write actions over IPC
    let sock = env.temp.path().join("omawarden.sock");
    assert_eq!(ipc(&sock, json!({ "action": "lock" }))["ok"], true);
    for (action, payload) in [
        (
            "send_create",
            json!({ "action": "send_create", "name": "Locked", "text": "x" }),
        ),
        (
            "send_edit",
            json!({ "action": "send_edit", "target": "send-uuid-1", "name": "Locked" }),
        ),
        (
            "send_remove_password",
            json!({ "action": "send_remove_password", "target": "send-uuid-1" }),
        ),
        (
            "send_delete",
            json!({ "action": "send_delete", "target": "send-uuid-1" }),
        ),
    ] {
        let resp = ipc(&sock, payload);
        assert_eq!(
            resp["ok"], false,
            "locked daemon must reject {action} directly: {resp}"
        );
    }
}

#[test]
fn rule11_zero_argv_stdin_conflicts_and_deletion_bounds_fail_closed() {
    let env = TestSendWriteEnv::new(true);

    // Reject plain --text argv
    let bad_text = env.cli(
        &[
            "send", "create", "--name", "Bad", "--text", "secret", "--json",
        ],
        None,
        &[],
    );
    assert!(!bad_text.status.success());
    let v: Value = serde_json::from_slice(&bad_text.stdout).unwrap();
    assert!(v["error"].as_str().unwrap().contains("Refusing --text"));

    // Reject plain --password argv
    let bad_pw = env.cli(
        &[
            "send",
            "create",
            "--name",
            "Bad",
            "--stdin",
            "--password",
            "secret",
            "--json",
        ],
        Some("body"),
        &[],
    );
    assert!(!bad_pw.status.success());
    let v: Value = serde_json::from_slice(&bad_pw.stdout).unwrap();
    assert!(v["error"].as_str().unwrap().contains("Refusing --password"));

    // Reject combining two *-stdin flags
    let dual_stdin = env.cli(
        &[
            "send",
            "create",
            "--name",
            "Bad",
            "--stdin",
            "--password-stdin",
            "--json",
        ],
        Some("body"),
        &[],
    );
    assert!(!dual_stdin.status.success());
    let v: Value = serde_json::from_slice(&dual_stdin.stdout).unwrap();
    assert!(v["error"].as_str().unwrap().contains("*-stdin"));

    // Reject deletion window > 31 days
    let too_long = env.cli(
        &[
            "send",
            "create",
            "--name",
            "TooLong",
            "--stdin",
            "--delete-in",
            "32d",
            "--json",
        ],
        Some("body"),
        &[],
    );
    assert!(!too_long.status.success());
    let v: Value = serde_json::from_slice(&too_long.stdout).unwrap();
    assert!(v["error"].as_str().unwrap().contains("31 days"));

    // Reject past deletion_date
    let in_past = env.cli(
        &[
            "send",
            "create",
            "--name",
            "Past",
            "--stdin",
            "--deletion-date",
            "2020-01-01T00:00:00Z",
            "--json",
        ],
        Some("body"),
        &[],
    );
    assert!(!in_past.status.success());
}

#[test]
fn server_capability_matrix_gates_send_writes_fail_closed() {
    let env = TestSendWriteEnv::new(false);

    // Blocked when server advertises bitwarden-send = false
    let blocked = env.cli(
        &["send", "create", "--name", "Blocked", "--stdin", "--json"],
        Some("body"),
        &[],
    );
    assert!(!blocked.status.success());
    let v: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert!(
        v["error"].as_str().unwrap().contains("bitwarden-send"),
        "expected bitwarden-send gating error, got: {v}"
    );

    // Explicit --ignore-server-capabilities bypasses the gate
    let bypassed = env.cli(
        &[
            "send",
            "create",
            "--name",
            "Bypassed",
            "--stdin",
            "--ignore-server-capabilities",
            "--json",
        ],
        Some("body"),
        &[],
    );
    assert!(
        bypassed.status.success(),
        "bypass failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bypassed.stdout),
        String::from_utf8_lossy(&bypassed.stderr)
    );
}
