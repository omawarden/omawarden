//! End-to-end CLI ↔ Real Daemon ↔ Loopback Mock Server integration tests for
//! Phase B File Send (`file/v2`): Direct upload, Azure single-block & multi-block
//! with SAS renewal, size cap enforcement, Phase-2 failure automatic DELETE rollback,
//! HTTP 404 fail-closed on legacy servers, and `"send_file"` capability gating
//! (omawarden/omawarden#57).

use omawarden_engine::crypto::{
    decrypt_attachment_blob, derive_master_key, derive_send_key, unwrap_send_seed, KdfType,
    SymmetricCryptoKey,
};
use omawarden_engine::daemon::CURRENT_SCHEMA_VERSION;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::{
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
};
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

fn read_http_request(stream: &mut TcpStream) -> (String, String, HashMap<String, String>, Vec<u8>) {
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
    let mut lines = header_str.lines();
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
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
    (method, path, headers, body)
}

fn extract_multipart_data_part(content_type: &str, body: &[u8]) -> Vec<u8> {
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .expect("multipart boundary")
        .trim();
    let header_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("part header end")
        + 4;
    let closing = format!("\r\n--{boundary}--");
    let end_pos = body[header_end..]
        .windows(closing.len())
        .position(|w| w == closing.as_bytes())
        .expect("closing boundary");
    body[header_end..header_end + end_pos].to_vec()
}

#[derive(Clone, Copy)]
enum MockFileMode {
    DirectOk,
    DirectPhase2Fail,
    AzureSingleOk,
    AzureMultiBlockWithRenewal,
    Legacy404,
}

type AzureBlocks = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct MockFileSendServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    uploaded_blob: Arc<Mutex<Vec<u8>>>,
    azure_blocks: AzureBlocks,
    azure_auth_seen: Arc<AtomicBool>,
    renew_count: Arc<AtomicUsize>,
    rollback_deletes: Arc<Mutex<Vec<String>>>,
    http_calls: Arc<AtomicUsize>,
}

impl Drop for MockFileSendServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_file_send_server(mode: MockFileMode) -> MockFileSendServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let base_url_bg = base_url.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let uploaded_blob = Arc::new(Mutex::new(Vec::<u8>::new()));
    let uploaded_blob_bg = Arc::clone(&uploaded_blob);
    let azure_blocks = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let azure_blocks_bg = Arc::clone(&azure_blocks);
    let azure_auth_seen = Arc::new(AtomicBool::new(false));
    let azure_auth_bg = Arc::clone(&azure_auth_seen);
    let renew_count = Arc::new(AtomicUsize::new(0));
    let renew_bg = Arc::clone(&renew_count);
    let rollback_deletes = Arc::new(Mutex::new(Vec::<String>::new()));
    let rollback_bg = Arc::clone(&rollback_deletes);
    let http_calls = Arc::new(AtomicUsize::new(0));
    let http_calls_bg = Arc::clone(&http_calls);
    let seq = Arc::new(AtomicUsize::new(1));

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let (method, path, headers, body_bytes) = read_http_request(&mut stream);
                    http_calls_bg.fetch_add(1, Ordering::SeqCst);

                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/api/config") => (
                            "200 OK",
                            serde_json::to_string(&json!({
                                "version": "2026.1.0",
                                "featureStates": { "bitwarden-send": true }
                            }))
                            .unwrap(),
                        ),
                        ("GET", "/api/version") => ("200 OK", "\"2026.1.0\"".to_string()),
                        ("POST", "/api/sends/file/v2") => {
                            if matches!(mode, MockFileMode::Legacy404) {
                                ("404 Not Found", "{\"message\":\"Not Found\"}".to_string())
                            } else {
                                let req_json: Value =
                                    serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
                                let n = seq.fetch_add(1, Ordering::SeqCst);
                                let send_id = format!("file-send-{n}");
                                let access_id = format!("file-acc-{n}");
                                let file_id = format!("file-id-{n}");
                                let mut send_resp = req_json.clone();
                                send_resp["id"] = json!(send_id);
                                send_resp["accessId"] = json!(access_id);
                                send_resp["accessCount"] = json!(0);
                                send_resp["revisionDate"] = json!("2026-12-23T06:00:00Z");
                                send_resp["file"]["id"] = json!(file_id);
                                send_resp["file"]["size"] = req_json["fileLength"].clone();
                                send_resp["file"]["sizeName"] = json!("1 KB");

                                let (upload_type, url) = match mode {
                                    MockFileMode::DirectOk | MockFileMode::DirectPhase2Fail => {
                                        (0u64, String::new())
                                    }
                                    MockFileMode::AzureSingleOk => (
                                        1u64,
                                        format!(
                                            "{base_url_bg}/azure/blob?se=2099-01-01T00:00:00Z&sig=initial"
                                        ),
                                    ),
                                    MockFileMode::AzureMultiBlockWithRenewal => (
                                        1u64,
                                        format!(
                                            "{base_url_bg}/azure/blob?se=2020-01-01T00:00:00Z&sig=expired"
                                        ),
                                    ),
                                    MockFileMode::Legacy404 => unreachable!(),
                                };
                                (
                                    "200 OK",
                                    serde_json::to_string(&json!({
                                        "fileUploadType": upload_type,
                                        "url": url,
                                        "sendResponse": send_resp
                                    }))
                                    .unwrap(),
                                )
                            }
                        }
                        ("POST", p) if p.starts_with("/api/sends/") && p.contains("/file/") => {
                            if matches!(mode, MockFileMode::DirectPhase2Fail) {
                                (
                                    "500 Internal Server Error",
                                    "{\"message\":\"disk full\"}".to_string(),
                                )
                            } else {
                                let ct = headers
                                    .get("content-type")
                                    .map(String::as_str)
                                    .unwrap_or("");
                                let blob = extract_multipart_data_part(ct, &body_bytes);
                                *uploaded_blob_bg.lock().unwrap() = blob;
                                ("200 OK", String::new())
                            }
                        }
                        ("GET", p) if p.starts_with("/api/sends/") && p.ends_with("/renew") => {
                            renew_bg.fetch_add(1, Ordering::SeqCst);
                            (
                                "200 OK",
                                serde_json::to_string(&json!({
                                    "url": format!(
                                        "{base_url_bg}/azure/blob?se=2099-01-01T00:00:00Z&sig=renewed"
                                    )
                                }))
                                .unwrap(),
                            )
                        }
                        ("PUT", p) if p.starts_with("/azure/blob") => {
                            if headers.contains_key("authorization") {
                                azure_auth_bg.store(true, Ordering::SeqCst);
                            }
                            if p.contains("comp=blocklist") {
                                // Assemble blocks in order
                                let blocks = azure_blocks_bg.lock().unwrap();
                                let mut assembled = Vec::new();
                                for (_, b) in blocks.iter() {
                                    assembled.extend_from_slice(b);
                                }
                                *uploaded_blob_bg.lock().unwrap() = assembled;
                                ("201 Created", String::new())
                            } else if p.contains("comp=block") {
                                azure_blocks_bg
                                    .lock()
                                    .unwrap()
                                    .push((p.to_string(), body_bytes));
                                ("201 Created", String::new())
                            } else {
                                *uploaded_blob_bg.lock().unwrap() = body_bytes;
                                ("201 Created", String::new())
                            }
                        }
                        ("DELETE", p) if p.starts_with("/api/sends/") => {
                            let id = p.trim_start_matches("/api/sends/").to_string();
                            rollback_bg.lock().unwrap().push(id);
                            ("200 OK", String::new())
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

    MockFileSendServer {
        base_url,
        stop,
        handle: Some(handle),
        uploaded_blob,
        azure_blocks,
        azure_auth_seen,
        renew_count,
        rollback_deletes,
        http_calls,
    }
}

struct TestFileSendEnv {
    temp: tempfile::TempDir,
    _daemon: DaemonGuard,
    server: MockFileSendServer,
    user_key: SymmetricCryptoKey,
}

impl TestFileSendEnv {
    fn new(
        mode: MockFileMode,
        max_attachment_size_mb: u64,
        daemon_extra_env: &[(&str, &str)],
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let email = "file-send@example.invalid";
        let password = "file-send-master-pw";
        let master =
            derive_master_key(email, password, KdfType::Pbkdf2Sha256, 100_000, None, None).unwrap();
        let stretched = SymmetricCryptoKey::from_master_key(master.as_slice());
        let user_key = SymmetricCryptoKey::from_raw_bytes(&[0x66; 64]).unwrap();
        let enc_user_key = stretched.encrypt(&[0x66; 64]).unwrap();

        let server = spawn_mock_file_send_server(mode);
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
                "clipboard_clear_seconds": 30,
                "max_attachment_size_mb": max_attachment_size_mb
            }))
            .unwrap(),
        )
        .unwrap();

        fs::write(
            dir.join("data.json"),
            serde_json::to_string_pretty(&json!({
                "server_url": base_url,
                "user_email": email,
                "user_id": "user-file-send",
                "credential_id": "11223344556677889900aabbccddeeff",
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

        let mut dcmd = Command::new(env!("CARGO_BIN_EXE_omawarden"));
        dcmd.arg("daemon")
            .env_clear()
            .env("HOME", dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("XDG_RUNTIME_DIR", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in daemon_extra_env {
            dcmd.env(k, v);
        }
        let daemon_child = dcmd.spawn().expect("spawn daemon");

        let env = Self {
            temp,
            _daemon: DaemonGuard(daemon_child),
            server,
            user_key,
        };

        let sock = env.temp.path().join("omawarden.sock");
        let ping = ipc(&sock, json!({ "action": "ping" }));
        assert_eq!(ping["ok"], true);
        assert_eq!(ping["schema_version"], CURRENT_SCHEMA_VERSION);
        let caps: Vec<&str> = ping["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            caps.contains(&"send_file"),
            "ping.capabilities must advertise 'send_file': {ping}"
        );

        let unlock = ipc(&sock, json!({ "action": "unlock", "password": password }));
        assert_eq!(unlock["ok"], true, "unlock failed: {unlock}");

        env
    }

    fn cli(&self, args: &[&str]) -> Output {
        let dir = self.temp.path();
        Command::new(env!("CARGO_BIN_EXE_omawarden"))
            .args(args)
            .env_clear()
            .env("HOME", dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("XDG_RUNTIME_DIR", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .stdin(Stdio::null())
            .output()
            .expect("run omawarden cli")
    }

    fn decrypt_persisted_blob(&self, send_id: &str) -> Vec<u8> {
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(self.temp.path().join("data.json")).unwrap())
                .unwrap();
        let raw_send = raw["sends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"].as_str() == Some(send_id))
            .expect("persisted send");
        let seed = unwrap_send_seed(raw_send["key"].as_str().unwrap(), &self.user_key).unwrap();
        let send_key = derive_send_key(seed.as_slice()).unwrap();
        let blob = self.server.uploaded_blob.lock().unwrap().clone();
        decrypt_attachment_blob(&blob, &send_key).expect("blob must decrypt with Send key")
    }
}

#[test]
fn file_send_v2_direct_upload_encrypts_and_reconciles_cache() {
    let env = TestFileSendEnv::new(MockFileMode::DirectOk, 100, &[]);
    let sample = env.temp.path().join("quarterly-report.txt");
    let plaintext = b"confidential Q4 numbers 42-42-42";
    fs::write(&sample, plaintext).unwrap();

    // Omit --name -> defaults to file basename
    let out = env.cli(&[
        "send",
        "create",
        "--file",
        sample.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "direct file send failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["outcome"], "saved");
    assert_eq!(val["send"]["send_type"], 1);
    assert_eq!(val["send"]["name"], "quarterly-report.txt");
    assert_eq!(val["send"]["file"]["file_name"], "quarterly-report.txt");
    let send_id = val["send"]["id"].as_str().unwrap();

    // Verify uploaded EncArrayBuffer decrypts back to exact plaintext
    assert_eq!(env.decrypt_persisted_blob(send_id), plaintext);

    // Immediately visible in `send list`
    let list = env.cli(&["send", "list", "--json"]);
    let list_val: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_val["sends"].as_array().unwrap().len(), 1);
    assert_eq!(list_val["sends"][0]["type_name"], "File");
}

#[test]
fn file_send_v2_azure_single_and_multiblock_with_sas_renewal() {
    // 1. Single-block Azure PUT (no Authorization header)
    let env_single = TestFileSendEnv::new(MockFileMode::AzureSingleOk, 100, &[]);
    let file_a = env_single.temp.path().join("single.bin");
    let data_a = b"azure-single-block-payload";
    fs::write(&file_a, data_a).unwrap();

    let out = env_single.cli(&[
        "send",
        "create",
        "--file",
        file_a.to_str().unwrap(),
        "--name",
        "Azure Single",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "azure single failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert!(!env_single.server.azure_auth_seen.load(Ordering::SeqCst));
    assert_eq!(
        env_single.decrypt_persisted_blob(val["send"]["id"].as_str().unwrap()),
        data_a
    );

    // 2. Multi-block Azure PUT + SAS renewal (initial SAS `se` is expired)
    let env_multi = TestFileSendEnv::new(
        MockFileMode::AzureMultiBlockWithRenewal,
        100,
        &[
            ("OMA_TEST_AZURE_SINGLE_PUT_MAX_BYTES", "64"),
            ("OMA_TEST_AZURE_BLOCK_SIZE_BYTES", "32"),
        ],
    );
    let file_b = env_multi.temp.path().join("chunked.bin");
    let data_b = vec![0xABu8; 100];
    fs::write(&file_b, &data_b).unwrap();

    let out = env_multi.cli(&[
        "send",
        "create",
        "--file",
        file_b.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "azure multi failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert!(
        env_multi.server.renew_count.load(Ordering::SeqCst) >= 1,
        "expired SAS must trigger /renew"
    );
    assert!(
        env_multi.server.azure_blocks.lock().unwrap().len() >= 2,
        "multi-block upload must split into sequential blocks"
    );
    assert!(!env_multi.server.azure_auth_seen.load(Ordering::SeqCst));
    assert_eq!(
        env_multi.decrypt_persisted_blob(val["send"]["id"].as_str().unwrap()),
        data_b
    );
}

#[test]
fn file_send_v2_enforces_size_cap_rollback_and_404_fail_closed() {
    // 1. Oversized file (> 1 MiB cap) fails closed before any HTTP upload
    let env_cap = TestFileSendEnv::new(MockFileMode::DirectOk, 1, &[]);
    let big = env_cap.temp.path().join("too-big.bin");
    fs::write(&big, vec![0u8; 1024 * 1024 + 1]).unwrap();
    let calls_before = env_cap.server.http_calls.load(Ordering::SeqCst);
    let over = env_cap.cli(&["send", "create", "--file", big.to_str().unwrap(), "--json"]);
    assert!(!over.status.success());
    let over_val: Value = serde_json::from_slice(&over.stdout).unwrap();
    assert!(over_val["error"].as_str().unwrap().contains("exceeds"));
    // No POST /api/sends/file/v2 sent (at most capability discovery GET /api/config)
    assert!(env_cap.server.http_calls.load(Ordering::SeqCst) <= calls_before + 2);

    // 2. Phase 2 failure triggers automatic DELETE /api/sends/{id} rollback & leaves no orphaned Send
    let env_rb = TestFileSendEnv::new(MockFileMode::DirectPhase2Fail, 100, &[]);
    let sample = env_rb.temp.path().join("will-rollback.txt");
    fs::write(&sample, b"rollback me").unwrap();
    let rb = env_rb.cli(&[
        "send",
        "create",
        "--file",
        sample.to_str().unwrap(),
        "--json",
    ]);
    assert!(!rb.status.success());
    let rb_val: Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert!(rb_val["error"].as_str().unwrap().contains("rolled back"));
    assert_eq!(
        env_rb.server.rollback_deletes.lock().unwrap().as_slice(),
        &["file-send-1"]
    );
    let list = env_rb.cli(&["send", "list", "--json"]);
    let list_val: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_val["sends"].as_array().unwrap().len(), 0);

    // 3. Legacy v1-only server (HTTP 404 on /api/sends/file/v2) fails closed clearly
    let env_404 = TestFileSendEnv::new(MockFileMode::Legacy404, 100, &[]);
    let sample_404 = env_404.temp.path().join("legacy.txt");
    fs::write(&sample_404, b"legacy server").unwrap();
    let res_404 = env_404.cli(&[
        "send",
        "create",
        "--file",
        sample_404.to_str().unwrap(),
        "--json",
    ]);
    assert!(!res_404.status.success());
    let val_404: Value = serde_json::from_slice(&res_404.stdout).unwrap();
    assert!(
        val_404["error"].as_str().unwrap().contains("file/v2"),
        "expected file/v2 diagnostic, got: {val_404}"
    );
}

#[test]
fn file_send_fails_closed_when_daemon_lacks_send_file_capability() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let sock_path = dir.join("omawarden.sock");
    let sample = dir.join("gated.txt");
    fs::write(&sample, b"gated").unwrap();

    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let fake_daemon = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut line = String::new();
                    let _ = BufReader::new(&stream).read_line(&mut line);
                    let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    let reply = if req["action"] == "send_list" {
                        json!({
                            "ok": true,
                            "sends": []
                        })
                    } else {
                        json!({
                            "ok": true,
                            "pong": true,
                            "protocol_version": 1,
                            "schema_version": CURRENT_SCHEMA_VERSION,
                            "capabilities": ["send_text"],
                            "unlocked": true
                        })
                    };
                    let _ = writeln!(stream, "{reply}");
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let out = Command::new(env!("CARGO_BIN_EXE_omawarden"))
        .args([
            "send",
            "create",
            "--file",
            sample.to_str().unwrap(),
            "--json",
        ])
        .env_clear()
        .env("HOME", dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("XDG_RUNTIME_DIR", dir)
        .env("OMAWARDEN_DATA_DIR", dir)
        .env("OMAWARDEN_CONFIG_DIR", dir)
        .stdin(Stdio::null())
        .output()
        .expect("run omawarden send create --file");

    // Meanwhile Text Send (`send list`) continues working against the same `send_text`-only daemon
    let text_ok = Command::new(env!("CARGO_BIN_EXE_omawarden"))
        .args(["send", "list", "--json"])
        .env_clear()
        .env("HOME", dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("XDG_RUNTIME_DIR", dir)
        .env("OMAWARDEN_DATA_DIR", dir)
        .env("OMAWARDEN_CONFIG_DIR", dir)
        .stdin(Stdio::null())
        .output()
        .expect("run omawarden send list");
    assert!(
        text_ok.status.success(),
        "Text Send must still work without send_file: {}",
        String::from_utf8_lossy(&text_ok.stdout)
    );

    stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&sock_path);
    let _ = fake_daemon.join();

    assert!(!out.status.success(), "must fail closed without send_file");
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], false);
    assert!(
        val["error"].as_str().unwrap_or("").contains("send_file"),
        "expected missing send_file capability error, got: {val}"
    );
}
