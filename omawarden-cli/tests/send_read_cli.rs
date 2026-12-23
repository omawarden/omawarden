//! End-to-end CLI ↔ Real Daemon ↔ Loopback Mock Server integration tests for
//! `omawarden send list`, `omawarden send get`, sync persistence, lock purge,
//! and `"send_text"` Daemon Capability gating (omawarden/omawarden#55).

use omawarden_engine::crypto::{
    derive_master_key, derive_send_key, format_send_share_url, hash_send_password, wrap_send_seed,
    KdfType, SymmetricCryptoKey,
};
use omawarden_engine::daemon::CURRENT_SCHEMA_VERSION;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::{
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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

#[allow(clippy::too_many_arguments)]
fn build_encrypted_text_send(
    user_key: &SymmetricCryptoKey,
    id: &str,
    access_id: &str,
    seed: &[u8; 16],
    name: &str,
    text: &str,
    notes: Option<&str>,
    password: Option<&str>,
    disabled: bool,
) -> Value {
    let send_key = derive_send_key(seed).unwrap();
    let wrapped_key = wrap_send_seed(seed, user_key).unwrap();
    let enc_name = send_key.encrypt(name.as_bytes()).unwrap();
    let enc_text = send_key.encrypt(text.as_bytes()).unwrap();
    let enc_notes = notes.map(|n| send_key.encrypt(n.as_bytes()).unwrap());
    let pw_hash = password.map(|pw| hash_send_password(pw, seed).unwrap());
    json!({
        "id": id,
        "accessId": access_id,
        "type": 0,
        "name": enc_name,
        "notes": enc_notes,
        "key": wrapped_key,
        "text": {
            "text": enc_text,
            "hidden": true
        },
        "file": null,
        "maxAccessCount": 5,
        "accessCount": 1,
        "revisionDate": "2026-12-23T01:00:00Z",
        "expirationDate": "2026-12-25T01:00:00Z",
        "deletionDate": "2026-12-30T01:00:00Z",
        "password": pw_hash,
        "disabled": disabled,
        "hideEmail": true
    })
}

fn build_encrypted_file_send(
    user_key: &SymmetricCryptoKey,
    id: &str,
    access_id: &str,
    seed: &[u8; 16],
    name: &str,
    file_name: &str,
) -> Value {
    let send_key = derive_send_key(seed).unwrap();
    let wrapped_key = wrap_send_seed(seed, user_key).unwrap();
    let enc_name = send_key.encrypt(name.as_bytes()).unwrap();
    let enc_file_name = send_key.encrypt(file_name.as_bytes()).unwrap();
    json!({
        "id": id,
        "accessId": access_id,
        "type": 1,
        "name": enc_name,
        "notes": null,
        "key": wrapped_key,
        "text": null,
        "file": {
            "id": "file-abc-123",
            "fileName": enc_file_name,
            "size": 2048,
            "sizeName": "2 KB"
        },
        "maxAccessCount": null,
        "accessCount": 0,
        "revisionDate": "2026-12-23T02:00:00Z",
        "expirationDate": null,
        "deletionDate": "2026-12-30T02:00:00Z",
        "password": null,
        "disabled": false,
        "hideEmail": false
    })
}

struct MockSyncServer {
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockSyncServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_sync_server(sends_payload: Value) -> MockSyncServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let req_str = String::from_utf8_lossy(&buf);
                    let body = if req_str.starts_with("GET /api/sync") {
                        serde_json::to_string(&json!({
                            "profile": {
                                "id": "user-send-test",
                                "email": "send-test@example.invalid",
                                "organizations": []
                            },
                            "folders": [],
                            "collections": [],
                            "ciphers": [],
                            "sends": sends_payload
                        }))
                        .unwrap()
                    } else if req_str.starts_with("GET /api/config") {
                        serde_json::to_string(&json!({
                            "version": "2026.1.0",
                            "featureStates": { "bitwarden-send": true }
                        }))
                        .unwrap()
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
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

    MockSyncServer {
        base_url,
        stop,
        handle: Some(handle),
    }
}

struct TestSendEnv {
    temp: tempfile::TempDir,
    _daemon: DaemonGuard,
    _server: MockSyncServer,
    base_url: String,
    password: String,
}

impl TestSendEnv {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let email = "send-test@example.invalid";
        let password = "send-master-password";
        let master =
            derive_master_key(email, password, KdfType::Pbkdf2Sha256, 100_000, None, None).unwrap();
        let stretched = SymmetricCryptoKey::from_master_key(master.as_slice());
        let user_key = SymmetricCryptoKey::from_raw_bytes(&[0x42; 64]).unwrap();
        let enc_user_key = stretched.encrypt(&[0x42; 64]).unwrap();

        let seed_unique: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let seed_dup_1: [u8; 16] = [21; 16];
        let seed_dup_2: [u8; 16] = [22; 16];
        let seed_file: [u8; 16] = [33; 16];

        let sends_payload = json!([
            build_encrypted_text_send(
                &user_key,
                "11111111-1111-1111-1111-111111111111",
                "acc-unique-1",
                &seed_unique,
                "Deploy Token",
                "super-secret-deploy-token-999",
                Some("private sender note 777"),
                Some("send-pass-123"),
                false
            ),
            build_encrypted_text_send(
                &user_key,
                "22222222-2222-2222-2222-222222222222",
                "acc-dup-1",
                &seed_dup_1,
                "Shared Secret",
                "dup secret one",
                None,
                None,
                false
            ),
            build_encrypted_text_send(
                &user_key,
                "33333333-3333-3333-3333-333333333333",
                "acc-dup-2",
                &seed_dup_2,
                "Shared Secret",
                "dup secret two",
                None,
                None,
                true
            ),
            build_encrypted_file_send(
                &user_key,
                "44444444-4444-4444-4444-444444444444",
                "acc-file-1",
                &seed_file,
                "Audit Report",
                "audit-2026.pdf"
            )
        ]);

        let server = spawn_mock_sync_server(sends_payload);
        let base_url = server.base_url.clone();

        // Mock secret-tool returning a non-expired access token (or valid dummy token)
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
                "user_id": "user-send-test",
                "credential_id": "0123456789abcdef0123456789abcdef",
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
            .env("PATH", dir)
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
            _server: server,
            base_url,
            password: password.to_string(),
        };

        let sock = env.socket();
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
            caps.contains(&"send_text"),
            "ping.capabilities must advertise 'send_text': {ping}"
        );

        let unlock = ipc(
            &sock,
            json!({ "action": "unlock", "password": env.password }),
        );
        assert_eq!(unlock["ok"], true, "unlock failed: {unlock}");

        let sync = ipc(&sock, json!({ "action": "sync" }));
        assert_eq!(sync["ok"], true, "sync failed: {sync}");

        env
    }

    fn socket(&self) -> std::path::PathBuf {
        self.temp.path().join("omawarden.sock")
    }

    fn cli(&self, args: &[&str]) -> Output {
        let dir = self.temp.path();
        Command::new(env!("CARGO_BIN_EXE_omawarden"))
            .args(args)
            .env_clear()
            .env("HOME", dir)
            .env("PATH", dir)
            .env("XDG_RUNTIME_DIR", dir)
            .env("OMAWARDEN_DATA_DIR", dir)
            .env("OMAWARDEN_CONFIG_DIR", dir)
            .env("OMA_KEYRING_PROVIDER", "secret-tool")
            .stdin(Stdio::null())
            .output()
            .expect("run omawarden cli")
    }
}

#[cfg(unix)]
fn run_cli_in_pty(env: &TestSendEnv, args: &[&str]) -> (std::process::ExitStatus, String, String) {
    use std::ffi::CStr;
    use std::os::fd::FromRawFd;

    let dir = env.temp.path();
    let (mut master_file, slave_file) = unsafe {
        let master_fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master_fd >= 0, "posix_openpt failed");
        assert_eq!(libc::grantpt(master_fd), 0, "grantpt failed");
        assert_eq!(libc::unlockpt(master_fd), 0, "unlockpt failed");
        let name_ptr = libc::ptsname(master_fd);
        assert!(!name_ptr.is_null(), "ptsname failed");
        let slave_name = CStr::from_ptr(name_ptr).to_str().unwrap().to_string();
        let slave = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&slave_name)
            .expect("open PTY slave");
        (fs::File::from_raw_fd(master_fd), slave)
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_omawarden"))
        .args(args)
        .env_clear()
        .env("HOME", dir)
        .env("PATH", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("OMAWARDEN_DATA_DIR", dir)
        .env("OMAWARDEN_CONFIG_DIR", dir)
        .env("OMA_KEYRING_PROVIDER", "secret-tool")
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave_file))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let status = child.wait().unwrap();
    let mut stderr = String::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        let _ = err_pipe.read_to_string(&mut stderr);
    }

    // Set master non-blocking to drain buffered PTY stdout cleanly without hanging
    unsafe {
        let flags = libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&master_file), libc::F_GETFL);
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&master_file),
            libc::F_SETFL,
            flags | libc::O_NONBLOCK,
        );
    }
    let mut stdout_bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match master_file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => stdout_bytes.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }

    (
        status,
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr,
    )
}

#[test]
fn send_list_and_get_end_to_end_with_sync_disambiguation_and_lock_purge() {
    let env = TestSendEnv::new();
    let seed_unique: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let expected_url = format_send_share_url(&env.base_url, "acc-unique-1", &seed_unique).unwrap();

    // 1. Verify sync persisted encrypted sends in data.json (not plaintext!)
    let persisted = fs::read_to_string(env.temp.path().join("data.json")).unwrap();
    assert!(persisted.contains("11111111-1111-1111-1111-111111111111"));
    assert!(
        !persisted.contains("super-secret-deploy-token-999"),
        "plaintext Send text must never hit disk"
    );

    // 2. `send list --json` returns safe metadata only — zero share_url, text, or notes
    let list_json = env.cli(&["send", "list", "--json"]);
    assert!(
        list_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_json.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_json.stdout);
    assert!(!list_stdout.contains(&expected_url));
    assert!(!list_stdout.contains("share_url"));
    assert!(!list_stdout.contains("super-secret-deploy-token-999"));
    assert!(!list_stdout.contains("private sender note 777"));
    let list_val: Value = serde_json::from_slice(&list_json.stdout).unwrap();
    assert_eq!(list_val["ok"], true);
    assert_eq!(list_val["sends"].as_array().unwrap().len(), 4);

    // Human `send ls` also never prints URLs or secret text
    let list_human = env.cli(&["send", "ls"]);
    assert!(list_human.status.success());
    let human_stdout = String::from_utf8_lossy(&list_human.stdout);
    assert!(human_stdout.contains("Deploy Token"));
    assert!(human_stdout.contains("Audit Report"));
    assert!(human_stdout.contains("expires=2026-12-25T01:00:00Z"));
    assert!(!human_stdout.contains("/#/send/"));
    assert!(!human_stdout.contains("super-secret-deploy-token-999"));

    // 3. `send get` resolves by exact ID, exact access_id, and case-insensitive unique name
    for target in [
        "11111111-1111-1111-1111-111111111111",
        "acc-unique-1",
        "deploy token",
    ] {
        let out = env.cli(&["send", "get", target, "--url"]);
        assert!(
            out.status.success(),
            "target {target} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{expected_url}\n")
        );
    }

    // 4. Non-TTY `--field` extracts raw values cleanly
    let text_out = env.cli(&["send", "get", "Deploy Token", "--field", "text"]);
    assert!(text_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&text_out.stdout),
        "super-secret-deploy-token-999\n"
    );

    let notes_out = env.cli(&["send", "get", "Deploy Token", "--field", "notes"]);
    assert!(notes_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&notes_out.stdout),
        "private sender note 777\n"
    );

    // File Send has no text field -> fail closed
    let file_text_err = env.cli(&["send", "get", "Audit Report", "--field", "text"]);
    assert!(!file_text_err.status.success());
    assert!(file_text_err.stdout.is_empty());

    // 5. Duplicate name fails closed with structured `candidates`
    let amb_json = env.cli(&["send", "get", "shared secret", "--json"]);
    assert!(!amb_json.status.success());
    let amb_val: Value = serde_json::from_slice(&amb_json.stdout).unwrap();
    assert_eq!(amb_val["ok"], false);
    assert_eq!(amb_val["candidates"].as_array().unwrap().len(), 2);

    // Disambiguating by access_id succeeds
    let disamb = env.cli(&["send", "get", "acc-dup-2", "--field", "text"]);
    assert!(disamb.status.success());
    assert_eq!(String::from_utf8_lossy(&disamb.stdout), "dup secret two\n");

    // 5b. `send get --copy` copies share URL via session-scoped Clipboard Guard
    let copied_file = env.temp.path().join("copied-clipboard.txt");
    write_executable(
        &env.temp.path().join("wl-copy"),
        &format!(
            "#!/bin/sh\nif [ \"$1\" = \"--clear\" ]; then exit 0; fi\ncat > '{}'\n",
            copied_file.display()
        ),
    );
    let copy_out = Command::new(env!("CARGO_BIN_EXE_omawarden"))
        .args(["send", "get", "Deploy Token", "--copy", "--json"])
        .env_clear()
        .env("HOME", env.temp.path())
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", env.temp.path().display()),
        )
        .env("XDG_RUNTIME_DIR", env.temp.path())
        .env("OMAWARDEN_DATA_DIR", env.temp.path())
        .env("OMAWARDEN_CONFIG_DIR", env.temp.path())
        .env("OMA_KEYRING_PROVIDER", "secret-tool")
        .env("WAYLAND_DISPLAY", "fixture-wayland")
        .env("OMA_CLIPBOARD_PROVIDER", "wayland")
        .stdin(Stdio::null())
        .output()
        .expect("run send get --copy");
    assert!(
        copy_out.status.success(),
        "send get --copy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&copy_out.stdout),
        String::from_utf8_lossy(&copy_out.stderr)
    );
    let copy_val: Value = serde_json::from_slice(&copy_out.stdout).unwrap();
    assert_eq!(copy_val["ok"], true);
    assert_eq!(copy_val["copied"], true);
    assert_eq!(copy_val["field"], "url");
    assert_eq!(copy_val["timeout"], 30);
    assert_eq!(
        fs::read_to_string(&copied_file).unwrap(),
        expected_url,
        "Clipboard Guard must receive exact share URL"
    );

    // 6. Lock purges decrypted Sends; direct daemon IPC fails closed when locked (Rule 9)
    let lock_res = ipc(&env.socket(), json!({ "action": "lock" }));
    assert_eq!(lock_res["ok"], true);

    let direct_locked_list = ipc(&env.socket(), json!({ "action": "send_list" }));
    assert_eq!(
        direct_locked_list["ok"], false,
        "daemon must reject send_list directly when locked: {direct_locked_list}"
    );
    let direct_locked_get = ipc(
        &env.socket(),
        json!({ "action": "send_get", "target": "acc-unique-1" }),
    );
    assert_eq!(
        direct_locked_get["ok"], false,
        "daemon must reject send_get directly when locked: {direct_locked_get}"
    );

    let locked_list = env.cli(&["send", "list", "--json"]);
    assert!(!locked_list.status.success());
    let locked_val: Value = serde_json::from_slice(&locked_list.stdout).unwrap();
    assert_eq!(locked_val["ok"], false);

    // Re-unlock without syncing again -> sends restored from encrypted data.json
    let re_unlock = ipc(
        &env.socket(),
        json!({ "action": "unlock", "password": env.password }),
    );
    assert_eq!(re_unlock["ok"], true);
    let after_unlock = env.cli(&["send", "get", "acc-unique-1", "--url"]);
    assert!(after_unlock.status.success());
    assert_eq!(
        String::from_utf8_lossy(&after_unlock.stdout),
        format!("{expected_url}\n")
    );
}

#[cfg(unix)]
#[test]
fn send_get_redacts_sensitive_fields_on_interactive_tty_until_explicit_reveal() {
    let env = TestSendEnv::new();
    let seed_unique: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let expected_url = format_send_share_url(&env.base_url, "acc-unique-1", &seed_unique).unwrap();

    // Default TTY summary redacts text, notes, and share_url
    let (status, stdout, _stderr) = run_cli_in_pty(&env, &["send", "get", "Deploy Token"]);
    assert!(status.success());
    assert!(stdout.contains("Deploy Token"));
    assert!(stdout.contains("••••••••"));
    assert!(!stdout.contains("super-secret-deploy-token-999"));
    assert!(!stdout.contains("private sender note 777"));
    assert!(!stdout.contains(&expected_url));

    // TTY `--field text` without `--reveal` fails closed
    let (status, stdout, stderr) =
        run_cli_in_pty(&env, &["send", "get", "Deploy Token", "--field", "text"]);
    assert!(!status.success());
    assert!(!stdout.contains("super-secret-deploy-token-999"));
    assert!(stderr.contains("--reveal"));

    // TTY `--json` without `--reveal` fails closed
    let (status, stdout, _stderr) =
        run_cli_in_pty(&env, &["send", "get", "Deploy Token", "--json"]);
    assert!(!status.success());
    assert!(!stdout.contains("super-secret-deploy-token-999"));

    // TTY `--url` explicitly reveals share URL
    let (status, stdout, _stderr) = run_cli_in_pty(&env, &["send", "get", "Deploy Token", "--url"]);
    assert!(status.success());
    assert!(stdout.contains(&expected_url));

    // TTY `--reveal` reveals full summary
    let (status, stdout, _stderr) =
        run_cli_in_pty(&env, &["send", "get", "Deploy Token", "--reveal"]);
    assert!(status.success());
    assert!(stdout.contains("super-secret-deploy-token-999"));
    assert!(stdout.contains(&expected_url));
}

#[test]
fn send_cli_fails_closed_when_daemon_lacks_send_text_capability() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let sock_path = dir.join("omawarden.sock");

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
                    let reply = json!({
                        "ok": true,
                        "pong": true,
                        "protocol_version": 1,
                        "schema_version": CURRENT_SCHEMA_VERSION,
                        "capabilities": ["vault_get", "folder_crud"],
                        "unlocked": true
                    });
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
        .args(["send", "list", "--json"])
        .env_clear()
        .env("HOME", dir)
        .env("PATH", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("OMAWARDEN_DATA_DIR", dir)
        .env("OMAWARDEN_CONFIG_DIR", dir)
        .stdin(Stdio::null())
        .output()
        .expect("run omawarden send list");

    stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&sock_path);
    let _ = fake_daemon.join();

    assert!(!out.status.success(), "must fail closed without send_text");
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], false);
    assert!(
        val["error"].as_str().unwrap_or("").contains("send_text"),
        "expected missing send_text capability error, got: {val}"
    );
}
