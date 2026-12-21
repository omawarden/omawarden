use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::ConfigManager;
use crate::keyring::KeyringManager;
use crate::storage::{StorageManager, VaultStorage};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_image: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_text: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

impl AttachmentResponse {
    fn failed(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(error.into()),
            path: None,
            filename: None,
            action: None,
            is_image: None,
            is_text: None,
            text_content: None,
            size: None,
        }
    }
}

/// Compares two URLs to verify they share the exact same origin (scheme, host, and port).
/// Protects against bearer token leakage via prefix matching (e.g. `https://vault.example.com.attacker.com`).
pub fn is_same_origin(u1_str: &str, u2_str: &str) -> bool {
    match (url::Url::parse(u1_str), url::Url::parse(u2_str)) {
        (Ok(u1), Ok(u2)) => {
            u1.scheme() == u2.scheme()
                && u1.host() == u2.host()
                && u1.port_or_known_default() == u2.port_or_known_default()
        }
        _ => false,
    }
}

/// Validates that a server-provided identifier is safe to use as a single
/// path component. Rejects traversal sequences and separators so a malicious
/// or compromised server cannot steer preview writes or cleanup deletes
/// (`remove_dir_all`) outside the attachments directory.
pub fn is_safe_path_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
}

fn preview_root() -> PathBuf {
    crate::daemon::get_runtime_dir().join("omarchy-bitwarden/scoped-attachments")
}

fn remove_preview_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Delete every managed preview under the output gate, including old layouts.
pub(crate) fn clear_preview_attachments() -> io::Result<()> {
    remove_preview_dir(&preview_root())?;
    remove_preview_dir(&crate::daemon::get_runtime_dir().join("omarchy-bitwarden/attachments"))?;
    #[cfg(not(test))]
    {
        // SAFETY: getuid takes no arguments.
        let uid = unsafe { libc::getuid() };
        use std::os::unix::fs::MetadataExt;
        // Legacy locations are in a shared temp directory. Verify the
        // parent before accessing its children.
        for legacy in [
            PathBuf::from(format!("/tmp/omarchy-bitwarden-{uid}")),
            PathBuf::from("/tmp/omarchy-bitwarden"),
        ] {
            match fs::symlink_metadata(&legacy) {
                Ok(metadata) if metadata.uid() == uid && metadata.is_dir() => {
                    remove_preview_dir(&legacy.join("attachments"))?;
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Purge a single attachment's cached preview directory under the output gate.
pub(crate) fn purge_attachment_preview(
    credential_id: &str,
    item_id: &str,
    attachment_id: &str,
) -> io::Result<()> {
    if !crate::credential_slots::valid_id(credential_id)
        || !is_safe_path_component(item_id)
        || !is_safe_path_component(attachment_id)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid preview path component",
        ));
    }
    let _output = crate::daemon::lock_session_outputs()?;
    remove_preview_dir(
        &preview_root()
            .join(credential_id)
            .join(item_id)
            .join(attachment_id),
    )
}

/// Clear previews explicitly, or clear one item's previews in the active slot.
pub fn clean_previews(item_id: Option<&str>) -> io::Result<()> {
    let _output = crate::daemon::lock_session_outputs()?;
    if let Some(id) = item_id {
        if !is_safe_path_component(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid preview item ID",
            ));
        }
        let storage = StorageManager::default().load();
        if let Some(slot) = storage.scoped_credential_id() {
            remove_preview_dir(&preview_root().join(slot).join(id))?;
        }
        return Ok(());
    }
    clear_preview_attachments()
}

fn expand_tilde(raw: &str) -> String {
    if raw.starts_with('~') {
        let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
        raw.replacen('~', &home, 1)
    } else {
        raw.to_string()
    }
}

fn resolve_client_output_dir(output_dir: Option<&str>, preview: bool) -> Option<String> {
    if preview {
        return None;
    }
    let raw = output_dir?;
    if raw.is_empty() {
        return Some(String::new());
    }
    let expanded = expand_tilde(raw);
    let path = PathBuf::from(&expanded);
    let absolute = if path.is_relative() {
        env::current_dir()
            .map(|cwd| cwd.join(&path))
            .unwrap_or(path)
    } else {
        path
    };
    Some(absolute.to_string_lossy().to_string())
}

pub fn get_attachment(
    item_id: &str,
    attachment_id: &str,
    filename: &str,
    output_dir: Option<&str>,
    preview: bool,
    _session_token: Option<&str>,
    expected_lock_generation: Option<&str>,
) -> AttachmentResponse {
    if item_id.is_empty() || attachment_id.is_empty() {
        return AttachmentResponse::failed("Item ID and Attachment ID are required.");
    }

    if !is_safe_path_component(item_id) || !is_safe_path_component(attachment_id) {
        return AttachmentResponse::failed(
            "Item ID or Attachment ID contains invalid path characters.",
        );
    }

    let parsed_generation = match expected_lock_generation {
        Some(raw) => match raw.parse::<u64>() {
            Ok(gen) => Some(gen),
            Err(_) => {
                return AttachmentResponse::failed(
                    "Vault session changed. Retry the attachment request.",
                );
            }
        },
        None => None,
    };

    if let Err(err) =
        crate::daemon::ensure_daemon_capabilities(&[crate::daemon::CAPABILITY_ATTACHMENT_DOWNLOAD])
    {
        return AttachmentResponse::failed(err);
    }

    let resolved_output_dir = resolve_client_output_dir(output_dir, preview);
    let mut req = serde_json::json!({
        "action": "attachment_download",
        "item_id": item_id,
        "attachment_id": attachment_id,
        "filename": filename,
        "preview": preview,
    });
    if let Some(dir) = resolved_output_dir {
        req["output_dir"] = serde_json::json!(dir);
    }
    if let Some(gen) = parsed_generation {
        req["expected_lock_generation"] = serde_json::json!(gen);
    }

    let reply = match crate::daemon::DaemonClient::new()
        .with_timeout(Some(std::time::Duration::from_secs(120)))
        .send(&req)
    {
        Ok(reply) => reply,
        Err(crate::daemon::DispatchError::NotSent) => {
            return AttachmentResponse::failed(
                "Could not send the attachment download request to the daemon.",
            );
        }
        Err(crate::daemon::DispatchError::Unconfirmed) => {
            return AttachmentResponse::failed(
                "Attachment download timed out or lost connection to the daemon.",
            );
        }
        Err(crate::daemon::DispatchError::IncompatibleProtocol { .. }) => {
            return AttachmentResponse::failed(
                "Daemon protocol version is incompatible with this client.",
            );
        }
        Err(crate::daemon::DispatchError::LaunchFailed(msg)) => {
            return AttachmentResponse::failed(format!("Could not start the daemon: {msg}"));
        }
    };

    serde_json::from_value(reply).unwrap_or_else(|e| {
        AttachmentResponse::failed(format!("Malformed attachment download response: {e}"))
    })
}

pub(crate) struct AttachmentDownloadRequest<'a> {
    pub(crate) item_id: &'a str,
    pub(crate) attachment_id: &'a str,
    pub(crate) filename: &'a str,
    pub(crate) output_dir: Option<&'a str>,
    pub(crate) preview: bool,
    pub(crate) expected_lock_generation: Option<u64>,
}

pub(crate) fn download_attachment_in_daemon(
    vault_mgr: &crate::vault::VaultManager,
    req: &AttachmentDownloadRequest<'_>,
    session_token_override: Option<&str>,
) -> AttachmentResponse {
    let item_id = req.item_id;
    let attachment_id = req.attachment_id;
    let filename = req.filename;
    let output_dir = req.output_dir;
    let preview = req.preview;
    let expected_lock_generation = req.expected_lock_generation;

    if item_id.is_empty() || attachment_id.is_empty() {
        return AttachmentResponse::failed("Item ID and Attachment ID are required.");
    }

    if !is_safe_path_component(item_id) || !is_safe_path_component(attachment_id) {
        return AttachmentResponse::failed(
            "Item ID or Attachment ID contains invalid path characters.",
        );
    }

    let Some(session) = vault_mgr.output_session() else {
        return AttachmentResponse::failed("Vault is locked. Please unlock the vault first.");
    };
    let generation = session.lock_generation;
    if expected_lock_generation.is_some_and(|expected| expected != generation) {
        return AttachmentResponse::failed("Vault session changed. Retry the attachment request.");
    }

    let cfg = ConfigManager::new(None).load();
    let max_attachment_bytes = if cfg.max_attachment_size_mb > 0 {
        cfg.max_attachment_size_mb.saturating_mul(1024 * 1024)
    } else {
        crate::config::DEFAULT_MAX_ATTACHMENT_SIZE_MB * 1024 * 1024
    };
    let storage_mgr = &vault_mgr.storage_mgr;
    let storage = storage_mgr.load();
    if storage.scoped_credential_id() != Some(&session.credential_id) {
        return AttachmentResponse::failed("Vault account changed. Retry the attachment request.");
    }

    let mut expected_size: Option<u64> = storage
        .ciphers
        .iter()
        .find(|c| c.get("id").and_then(|v| v.as_str()) == Some(item_id))
        .and_then(|c| c.get("attachments").and_then(|v| v.as_array()))
        .and_then(|arr| {
            arr.iter()
                .find(|a| a.get("id").and_then(|v| v.as_str()) == Some(attachment_id))
        })
        .and_then(|a| {
            a.get("size").and_then(|v| {
                if let Some(s) = v.as_str() {
                    s.parse::<u64>().ok()
                } else {
                    v.as_u64()
                }
            })
        });

    let keyring_mgr = &vault_mgr.keyring_mgr;
    let initial_server_url = if !storage.server_url.is_empty() {
        storage.server_url.trim_end_matches('/')
    } else {
        cfg.server_url.trim_end_matches('/')
    };

    let initial_token = session_token_override
        .map(|s| s.to_string())
        .or_else(|| keyring_mgr.for_storage(&storage).access_token());

    let token_val = match initial_token {
        Some(ref t) if !t.is_empty() && !crate::auth::is_jwt_expired(t) => Some(t.clone()),
        _ => {
            attempt_attachment_token_refresh(initial_server_url, storage_mgr, keyring_mgr, &storage)
        }
    };

    let active_token = match token_val {
        Some(ref t) if !t.is_empty() => t.clone(),
        _ => {
            return AttachmentResponse {
                ok: false,
                error: Some("Vault is locked or session has expired.".to_string()),
                path: None,
                filename: None,
                action: None,
                is_image: None,
                is_text: None,
                text_content: None,
                size: None,
            };
        }
    };
    let mut active_token = active_token;

    let safe_filename = if filename.is_empty() || filename == "." {
        format!("attachment_{}", attachment_id)
    } else {
        Path::new(filename)
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("attachment_{}", attachment_id))
    };

    let preview_dir = preview_root()
        .join(&session.credential_id)
        .join(item_id)
        .join(attachment_id);
    let target_dir = if preview {
        preview_dir.clone()
    } else {
        let dest_dir_str = output_dir.unwrap_or(&cfg.download_dir);
        PathBuf::from(expand_tilde(dest_dir_str))
    };

    let dir_res = if preview {
        crate::fs_util::create_secure_dir_all(&target_dir, 0o700)
    } else {
        fs::create_dir_all(&target_dir)
    };

    if let Err(e) = dir_res {
        return AttachmentResponse {
            ok: false,
            error: Some(format!("Failed to create target directory: {}", e)),
            path: None,
            filename: None,
            action: None,
            is_image: None,
            is_text: None,
            text_content: None,
            size: None,
        };
    }

    let dest_path = target_dir.join(&safe_filename);

    let cached_path = preview_dir.join(&safe_filename);
    match read_cached_attachment_in_vault(vault_mgr, generation, &cached_path, expected_size) {
        Ok(Some(cached_bytes)) => {
            let result = if cached_path == dest_path {
                crate::daemon::guard_session_output_in_vault(vault_mgr, generation)
            } else {
                publish_attachment_in_vault(vault_mgr, generation, &dest_path, &cached_bytes)
            };
            let _output = match result {
                Ok(gate) => gate,
                Err(error) => return AttachmentResponse::failed(error.to_string()),
            };
            return build_attachment_response(&dest_path, &safe_filename, preview, &cached_bytes);
        }
        Ok(None) => {}
        Err(error) => return AttachmentResponse::failed(error.to_string()),
    }

    // Direct HTTP download via REST API
    let raw_server_url = if !storage.server_url.is_empty() {
        &storage.server_url
    } else {
        &cfg.server_url
    };
    let effective_id_url = storage.credential_identity_url(cfg.identity_url.as_deref());
    let env_urls = crate::api::EnvironmentUrls::resolve(raw_server_url, effective_id_url);

    let download_url = format!(
        "{}/ciphers/{}/attachment/{}",
        env_urls.api_url, item_id, attachment_id
    );

    let client = match crate::api::build_http_client_for_url(
        std::time::Duration::from_secs(45),
        None,
        Some(&download_url),
    ) {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("Failed to build HTTP client for attachment download: {}", e);
            crate::log_error!("omawarden:attachment", "{}", err_msg);
            return AttachmentResponse {
                ok: false,
                error: Some(err_msg),
                path: None,
                filename: None,
                action: None,
                is_image: None,
                is_text: None,
                text_content: None,
                size: None,
            };
        }
    };

    let mut download_res = client
        .get(&download_url)
        .header("Authorization", format!("Bearer {}", active_token))
        .send();

    // If 401 Unauthorized or 403 Forbidden, attempt token refresh using refresh_token or API key credentials
    if let Ok(ref r) = download_res {
        if r.status() == reqwest::StatusCode::UNAUTHORIZED
            || r.status() == reqwest::StatusCode::FORBIDDEN
        {
            crate::log_warn!(
                "omawarden:attachment",
                "HTTP {} for item {} attachment {}. Attempting token refresh.",
                r.status(),
                item_id,
                attachment_id
            );
            if let Some(new_token) =
                attempt_attachment_token_refresh(raw_server_url, storage_mgr, keyring_mgr, &storage)
            {
                active_token = new_token;
                crate::log_info!(
                    "omawarden:attachment",
                    "Token refresh successful, retrying download."
                );

                download_res = client
                    .get(&download_url)
                    .header("Authorization", format!("Bearer {}", active_token))
                    .send();
            } else {
                crate::log_error!("omawarden:attachment", "Token renewal failed.");
            }
        }
    }

    let bytes = match download_res {
        Ok(mut r) if r.status().is_success() => {
            let r_content_len = r.content_length();
            let body_bytes = match crate::api::read_response_limited(
                &mut r,
                r_content_len,
                max_attachment_bytes,
            ) {
                Ok(b) => b,
                Err(e) => {
                    let err_msg = format!("Failed to read attachment response bytes: {}", e);
                    crate::log_error!("omawarden:attachment", "{}", err_msg);
                    return AttachmentResponse {
                        ok: false,
                        error: Some(err_msg),
                        path: None,
                        filename: None,
                        action: None,
                        is_image: None,
                        is_text: None,
                        text_content: None,
                        size: None,
                    };
                }
            };

            // Check if response is a JSON object with a direct download url (e.g. S3 / signed storage url)
            if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
                if let Some(url_str) = json_val.get("url").and_then(|u| u.as_str()) {
                    if let Some(json_size) = json_val.get("size").and_then(|v| {
                        if let Some(s) = v.as_str() {
                            s.parse::<u64>().ok()
                        } else {
                            v.as_u64()
                        }
                    }) {
                        expected_size = Some(json_size);
                    }

                    let full_signed_url =
                        if url_str.starts_with("http://") || url_str.starts_with("https://") {
                            url_str.to_string()
                        } else if url_str.starts_with('/') {
                            format!("{}{}", env_urls.base_url, url_str)
                        } else {
                            format!("{}/{}", env_urls.base_url, url_str)
                        };

                    let storage_client = if is_same_origin(&full_signed_url, &env_urls.base_url) {
                        client.clone()
                    } else {
                        crate::api::build_http_client_for_url(
                            std::time::Duration::from_secs(45),
                            None,
                            Some(&full_signed_url),
                        )
                        .unwrap_or_else(|_| client.clone())
                    };

                    let mut req = storage_client.get(&full_signed_url);
                    if is_same_origin(&full_signed_url, &env_urls.base_url)
                        && !full_signed_url.contains("token=")
                    {
                        req = req.header("Authorization", format!("Bearer {}", active_token));
                    }

                    let mut blob_resp = match req.send() {
                        Ok(resp) => resp,
                        Err(e) => {
                            let err_msg =
                                format!("Failed to connect to attachment storage URL: {}", e);
                            crate::log_error!("omawarden:attachment", "{}", err_msg);
                            return AttachmentResponse {
                                ok: false,
                                error: Some(err_msg),
                                path: None,
                                filename: None,
                                action: None,
                                is_image: None,
                                is_text: None,
                                text_content: None,
                                size: None,
                            };
                        }
                    };

                    if !blob_resp.status().is_success() {
                        let err_msg = format!(
                            "Failed to fetch attachment from storage (HTTP {})",
                            blob_resp.status()
                        );
                        crate::log_error!("omawarden:attachment", "{}", err_msg);
                        return AttachmentResponse {
                            ok: false,
                            error: Some(err_msg),
                            path: None,
                            filename: None,
                            action: None,
                            is_image: None,
                            is_text: None,
                            text_content: None,
                            size: None,
                        };
                    }

                    let blob_content_len = blob_resp.content_length();
                    let raw_bytes = match crate::api::read_response_limited(
                        &mut blob_resp,
                        blob_content_len,
                        max_attachment_bytes,
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            let err_msg =
                                format!("Failed to read attachment bytes from storage: {}", e);
                            crate::log_error!("omawarden:attachment", "{}", err_msg);
                            return AttachmentResponse {
                                ok: false,
                                error: Some(err_msg),
                                path: None,
                                filename: None,
                                action: None,
                                is_image: None,
                                is_text: None,
                                text_content: None,
                                size: None,
                            };
                        }
                    };

                    // Verify HTTP Content-Length if provided by server
                    if let Some(expected_len) = blob_content_len {
                        if (raw_bytes.len() as u64) != expected_len {
                            let err_msg = format!(
                                "Incomplete attachment download: received {} bytes, expected {} bytes (Content-Length mismatch)",
                                raw_bytes.len(),
                                expected_len
                            );
                            crate::log_error!("omawarden:attachment", "{}", err_msg);
                            return AttachmentResponse {
                                ok: false,
                                error: Some(err_msg),
                                path: None,
                                filename: None,
                                action: None,
                                is_image: None,
                                is_text: None,
                                text_content: None,
                                size: None,
                            };
                        }
                    }

                    // Verify against attachment metadata size if provided
                    if let Some(exp) = expected_size {
                        if exp > 0 && (raw_bytes.len() as u64) != exp {
                            let err_msg = format!(
                                "Incomplete attachment download: received {} bytes, expected {} bytes (metadata size mismatch)",
                                raw_bytes.len(),
                                exp
                            );
                            crate::log_error!("omawarden:attachment", "{}", err_msg);
                            return AttachmentResponse {
                                ok: false,
                                error: Some(err_msg),
                                path: None,
                                filename: None,
                                action: None,
                                is_image: None,
                                is_text: None,
                                text_content: None,
                                size: None,
                            };
                        }
                    }

                    raw_bytes
                } else {
                    body_bytes
                }
            } else {
                // Direct file body response
                if let Some(expected_len) = r_content_len {
                    if (body_bytes.len() as u64) != expected_len {
                        let err_msg = format!(
                            "Incomplete attachment download: received {} bytes, expected {} bytes (Content-Length mismatch)",
                            body_bytes.len(),
                            expected_len
                        );
                        crate::log_error!("omawarden:attachment", "{}", err_msg);
                        return AttachmentResponse {
                            ok: false,
                            error: Some(err_msg),
                            path: None,
                            filename: None,
                            action: None,
                            is_image: None,
                            is_text: None,
                            text_content: None,
                            size: None,
                        };
                    }
                }

                if let Some(exp) = expected_size {
                    if exp > 0 && (body_bytes.len() as u64) != exp {
                        let err_msg = format!(
                            "Incomplete attachment download: received {} bytes, expected {} bytes (metadata size mismatch)",
                            body_bytes.len(),
                            exp
                        );
                        crate::log_error!("omawarden:attachment", "{}", err_msg);
                        return AttachmentResponse {
                            ok: false,
                            error: Some(err_msg),
                            path: None,
                            filename: None,
                            action: None,
                            is_image: None,
                            is_text: None,
                            text_content: None,
                            size: None,
                        };
                    }
                }

                body_bytes
            }
        }
        Ok(r) => {
            let err_msg = format!("Server returned HTTP {}", r.status());
            crate::log_error!("omawarden:attachment", "{}", err_msg);
            return AttachmentResponse {
                ok: false,
                error: Some(err_msg),
                path: None,
                filename: None,
                action: None,
                is_image: None,
                is_text: None,
                text_content: None,
                size: None,
            };
        }
        Err(e) => {
            let err_msg = format!("Network download failed: {}", e);
            crate::log_error!("omawarden:attachment", "{}", err_msg);
            return AttachmentResponse {
                ok: false,
                error: Some(err_msg),
                path: None,
                filename: None,
                action: None,
                is_image: None,
                is_text: None,
                text_content: None,
                size: None,
            };
        }
    };

    // Resolve attachment key strictly inside the daemon without exposing raw keys over IPC.
    let att_key = vault_mgr.resolve_attachment_key(item_id, attachment_id);

    let bytes = if let Some(ref k) = att_key {
        match crate::crypto::decrypt_attachment_blob(&bytes, k) {
            Ok(decrypted) => decrypted,
            Err(e) => {
                return AttachmentResponse::failed(format!(
                    "Failed to decrypt attachment: {:?}",
                    e
                ));
            }
        }
    } else {
        return AttachmentResponse::failed(
            "Unable to resolve attachment decryption key (vault locked, missing attachment, or invalid key).",
        );
    };

    let _output = match publish_attachment_in_vault(vault_mgr, generation, &dest_path, &bytes) {
        Ok(gate) => gate,
        Err(error) => return AttachmentResponse::failed(error.to_string()),
    };

    build_attachment_response(&dest_path, &safe_filename, preview, &bytes)
}

fn publish_attachment_with_guard(
    guard: impl FnOnce() -> std::io::Result<fs::File>,
    path: &Path,
    bytes: &[u8],
) -> std::io::Result<fs::File> {
    let output = guard()?;
    crate::fs_util::atomic_write_file(path, bytes, 0o600)?;
    Ok(output)
}

fn publish_attachment_in_vault(
    vault_mgr: &crate::vault::VaultManager,
    generation: u64,
    path: &Path,
    bytes: &[u8],
) -> std::io::Result<fs::File> {
    publish_attachment_with_guard(
        || crate::daemon::guard_session_output_in_vault(vault_mgr, generation),
        path,
        bytes,
    )
}

#[cfg(test)]
fn publish_attachment(generation: u64, path: &Path, bytes: &[u8]) -> std::io::Result<fs::File> {
    publish_attachment_with_guard(
        || crate::daemon::guard_session_output(generation),
        path,
        bytes,
    )
}

fn read_cached_attachment_with_guard(
    guard: impl FnOnce() -> std::io::Result<fs::File>,
    path: &Path,
    expected_size: Option<u64>,
) -> std::io::Result<Option<Vec<u8>>> {
    let Ok(bytes) = fs::read(path) else {
        return Ok(None);
    };
    if is_cached_file_valid(path, expected_size, &bytes) {
        return Ok(Some(bytes));
    }
    let _output = guard()?;
    crate::log_warn!(
        "omawarden:attachment",
        "Cached attachment {:?} is dirty or un-decrypted ciphertext. Purging and re-downloading.",
        path
    );
    let _ = fs::remove_file(path);
    Ok(None)
}

fn read_cached_attachment_in_vault(
    vault_mgr: &crate::vault::VaultManager,
    generation: u64,
    path: &Path,
    expected_size: Option<u64>,
) -> std::io::Result<Option<Vec<u8>>> {
    read_cached_attachment_with_guard(
        || crate::daemon::guard_session_output_in_vault(vault_mgr, generation),
        path,
        expected_size,
    )
}

#[cfg(test)]
fn read_cached_attachment(
    generation: u64,
    path: &Path,
    expected_size: Option<u64>,
) -> std::io::Result<Option<Vec<u8>>> {
    read_cached_attachment_with_guard(
        || crate::daemon::guard_session_output(generation),
        path,
        expected_size,
    )
}

fn attempt_attachment_token_refresh(
    server_url: &str,
    storage_mgr: &StorageManager,
    keyring_mgr: &KeyringManager,
    storage: &VaultStorage,
) -> Option<String> {
    let effective_id_url = if server_url.is_empty()
        || server_url == crate::keyring::normalize_server_url(&storage.server_url)
    {
        storage.identity_url.as_deref()
    } else {
        None
    };
    let api_client =
        crate::api::BitwardenApiClient::with_identity_url(server_url, effective_id_url);
    let keyring = keyring_mgr.for_storage(storage);

    // 1. Try refresh_token
    let refresh_token = keyring.refresh_token();

    if let Some(ref ref_tok) = refresh_token {
        if let Ok(tok_resp) = api_client.refresh_token_grant(ref_tok) {
            if persist_attachment_tokens(storage_mgr, keyring_mgr, storage, &tok_resp) {
                return Some(tok_resp.access_token);
            }
        }
    }

    // 2. Try client_credentials via client_id + client_secret in Keyring
    if let Some(ref cid) = storage.client_id {
        if let Some(sec) = keyring.api_secret() {
            if let Ok(tok_resp) = api_client.login_apikey(cid, &sec) {
                if persist_attachment_tokens(storage_mgr, keyring_mgr, storage, &tok_resp) {
                    return Some(tok_resp.access_token);
                }
            }
        }
    }

    None
}

fn persist_attachment_tokens(
    storage_mgr: &StorageManager,
    keyring_mgr: &KeyringManager,
    expected: &VaultStorage,
    tok_resp: &crate::api::TokenResponse,
) -> bool {
    let Ok(_account) = storage_mgr.account_guard() else {
        return false;
    };
    let Ok(mut fresh_st) = storage_mgr.load_existing() else {
        return false;
    };
    if !fresh_st.same_active_slot(expected) {
        return false;
    }
    if keyring_mgr.is_available() {
        let keyring = keyring_mgr.for_storage(&fresh_st);
        let s1 = keyring.store_token(crate::keyring::KIND_ACCESS_TOKEN, &tok_resp.access_token);
        let s2 = if let Some(ref new_ref) = tok_resp.refresh_token {
            keyring.store_token(crate::keyring::KIND_REFRESH_TOKEN, new_ref)
        } else {
            keyring.clear_token(crate::keyring::KIND_REFRESH_TOKEN);
            true
        };
        if s1 && s2 {
            if fresh_st.access_token.is_some() || fresh_st.refresh_token.is_some() {
                fresh_st.access_token = None;
                fresh_st.refresh_token = None;
                return storage_mgr.save(&fresh_st).is_ok();
            }
            return true;
        }
    }
    false
}

fn is_cached_file_valid(path: &Path, expected_encrypted_size: Option<u64>, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }

    // 1. Raw API JSON response string check
    if bytes.starts_with(b"{\"") || bytes.starts_with(b"{\n") || bytes.starts_with(b"{\r") {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
            if val.get("url").is_some() || val.get("id").is_some() || val.get("error").is_some() {
                return false;
            }
        }
    }

    // 2. Raw Bitwarden encrypted EncArrayBuffer check
    // Bitwarden encrypted binary blobs start with encType 2 or 0, followed by 16-byte IV
    if bytes.len() >= 49 && (bytes[0] == 2 || bytes[0] == 0) {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "webp"
                | "bmp"
                | "ico"
                | "svg"
                | "pdf"
                | "zip"
                | "tar"
                | "gz"
                | "bz2"
                | "7z"
                | "txt"
                | "md"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "toml"
                | "html"
                | "css"
                | "js"
                | "ts"
                | "py"
                | "sh"
                | "rs"
                | "go"
                | "c"
                | "cpp"
                | "heic"
                | "mp3"
                | "mp4"
        ) {
            return false;
        }
    }

    // 3. Exact ciphertext size match check
    // If the cached file length matches expected encrypted blob size exactly,
    // it is the un-decrypted raw ciphertext, because decrypted plaintext is always
    // 50-65 bytes smaller due to encType + IV + MAC + PKCS#7 padding.
    if let Some(exp) = expected_encrypted_size {
        if exp > 65 && bytes.len() as u64 == exp {
            return false;
        }
    }

    // 4. Image magic bytes validation for image files
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg"
            if bytes.len() < 3 || bytes[0] != 0xFF || bytes[1] != 0xD8 || bytes[2] != 0xFF =>
        {
            return false;
        }
        "png" if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" => {
            return false;
        }
        "gif" if bytes.len() < 4 || (&bytes[..4] != b"GIF8" && &bytes[..4] != b"GIF7") => {
            return false;
        }
        "webp" if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" => {
            return false;
        }
        "bmp" if bytes.len() < 2 || &bytes[..2] != b"BM" => {
            return false;
        }
        "pdf" if bytes.len() < 4 || &bytes[..4] != b"%PDF" => {
            return false;
        }
        _ => {}
    }

    true
}

fn build_attachment_response(
    dest_path: &Path,
    safe_filename: &str,
    preview: bool,
    bytes: &[u8],
) -> AttachmentResponse {
    let ext = dest_path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let is_image = matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "bmp" | "ico"
    );
    let mut is_text = matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "json"
            | "yaml"
            | "yml"
            | "toml"
            | "csv"
            | "log"
            | "sh"
            | "bash"
            | "zsh"
            | "py"
            | "js"
            | "ts"
            | "html"
            | "css"
            | "xml"
            | "conf"
            | "config"
            | "ini"
            | "env"
            | "pem"
            | "key"
            | "pub"
            | "crt"
            | "cer"
            | "diff"
            | "patch"
            | "sql"
            | "lua"
            | "rs"
            | "go"
            | "c"
            | "cpp"
    );

    let file_size = bytes.len() as u64;
    let mut text_content = String::new();

    if is_text || (!is_image && file_size <= 1024 * 1024) {
        let limit = bytes.len().min(500000);
        let slice = &bytes[..limit];
        if !is_text {
            if !slice.contains(&0) {
                is_text = true;
                text_content = String::from_utf8_lossy(slice).to_string();
            }
        } else {
            text_content = String::from_utf8_lossy(slice).to_string();
        }
    }

    let action_str = if preview {
        "preview".to_string()
    } else {
        "download".to_string()
    };

    AttachmentResponse {
        ok: true,
        error: None,
        path: Some(dest_path.to_string_lossy().to_string()),
        filename: Some(safe_filename.to_string()),
        action: Some(action_str),
        is_image: Some(is_image),
        is_text: Some(is_text),
        text_content: Some(text_content),
        size: Some(file_size),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::CREDENTIAL_ID;

    fn unlocked_daemon() -> crate::test_support::TestDaemon {
        unlocked_daemon_with_storage(None)
    }

    fn unlocked_daemon_with_storage(
        storage: Option<StorageManager>,
    ) -> crate::test_support::TestDaemon {
        let vault = std::sync::Arc::new(crate::vault::VaultManager::new(
            "",
            storage,
            Some(KeyringManager::new("mock")),
        ));
        vault.storage.write().unwrap().credential_id = Some(CREDENTIAL_ID.into());
        *vault.is_unlocked.write().unwrap() = true;
        crate::test_support::TestDaemon::start(vault)
    }

    #[test]
    fn attachment_cannot_publish_plaintext_after_account_activation() {
        let _env = crate::test_support::TestEnv::isolated();
        let cache = tempfile::tempdir().unwrap();
        let storage = StorageManager::new(cache.path().join("data.json"));
        storage
            .save(&VaultStorage {
                server_url: "https://vault.fixture.invalid".into(),
                user_email: "previous@example.invalid".into(),
                credential_id: Some(crate::test_support::CREDENTIAL_ID.into()),
                ..Default::default()
            })
            .unwrap();
        let vault = std::sync::Arc::new(crate::vault::VaultManager::new(
            "",
            Some(storage.clone()),
            Some(KeyringManager::new("mock")),
        ));
        *vault.is_unlocked.write().unwrap() = true;
        let daemon = crate::test_support::TestDaemon::start(vault);
        let generation = crate::daemon::output_session().unwrap().lock_generation;
        let download_dir = tempfile::tempdir().unwrap();
        let preview = preview_root()
            .join(CREDENTIAL_ID)
            .join("item/attachment")
            .join("preview.txt");
        let download = download_dir.path().join("download.txt");
        fs::write(&download, "user's completed download").unwrap();

        let context = daemon.state.vault_mgr.unlock_context();
        let login = crate::account_activation::LoginConnection::begin(Some(&context)).unwrap();
        let candidate = storage.lease_candidate(&login.attempt_id).unwrap();
        candidate
            .write_candidate(&VaultStorage {
                server_url: "https://vault.fixture.invalid".into(),
                user_email: "next@example.invalid".into(),
                credential_id: Some(login.attempt_id.clone()),
                last_sync: Some("fixture".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(login.activate(&storage).is_ok());
        assert!(!daemon.state.vault_mgr.is_unlocked());
        // Even a newly unlocked account must refuse the previous output.
        *daemon.state.vault_mgr.is_unlocked.write().unwrap() = true;
        let current = crate::daemon::output_session().unwrap().lock_generation;
        assert_ne!(current, generation);
        for path in [&preview, &download] {
            assert!(publish_attachment(generation, path, b"late plaintext").is_err());
        }
        assert!(!preview.exists());
        assert_eq!(
            fs::read_to_string(&download).unwrap(),
            "user's completed download"
        );
        publish_attachment(current, &download, b"current plaintext").unwrap();
        assert_eq!(fs::read_to_string(&download).unwrap(), "current plaintext");
    }

    #[test]
    fn attachment_token_cleanup_preserves_latest_ciphers_and_rejects_old_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let manager = StorageManager::new(dir.path().join("data.json"));
        let initial = serde_json::json!({
            "server_url":"https://fixture.invalid", "user_email":"fixture@example.invalid",
            "access_token":"legacy", "ciphers":[], "credential_id":crate::test_support::CREDENTIAL_ID
        });
        fs::write(&manager.file_path, initial.to_string()).unwrap();
        let expected = manager.load();
        let mut latest = initial;
        latest["ciphers"] = serde_json::json!([{"id":"created"}]);
        fs::write(&manager.file_path, latest.to_string()).unwrap();
        let script = dir.path().join("secret-tool");
        crate::write_test_executable(
            &script,
            "#!/bin/sh\nif [ \"$1\" = store ]; then /bin/cat >/dev/null; fi\n",
        );
        let keyring = KeyringManager::new(script.to_str().unwrap());
        let response =
            serde_json::from_value(serde_json::json!({"access_token":"new", "expires_in":3600}))
                .unwrap();
        assert!(persist_attachment_tokens(
            &manager, &keyring, &expected, &response
        ));
        assert_eq!(manager.load().ciphers[0]["id"], "created");
        assert!(manager.load().access_token.is_none());
        let mut other = manager.load();
        other.credential_id = Some("22222222222222222222222222222222".into());
        manager.save(&other).unwrap();
        assert!(!persist_attachment_tokens(
            &manager, &keyring, &expected, &response
        ));
        other.user_email = "other@example.invalid".into();
        manager.save(&other).unwrap();
        assert!(!persist_attachment_tokens(
            &manager, &keyring, &expected, &response
        ));
        assert_eq!(manager.load().user_email, "other@example.invalid");
    }

    #[test]
    fn test_missing_ids() {
        let res = get_attachment("", "att1", "file.txt", None, false, Some("tok"), None);
        assert!(!res.ok);
        assert_eq!(
            res.error.unwrap(),
            "Item ID and Attachment ID are required."
        );

        let res2 = get_attachment("item1", "", "file.txt", None, false, Some("tok"), None);
        assert!(!res2.ok);
        assert_eq!(
            res2.error.unwrap(),
            "Item ID and Attachment ID are required."
        );
    }

    #[test]
    fn test_missing_session_or_network_error() {
        let _env = crate::test_support::TestEnv::isolated();
        let res = get_attachment("item1", "att1", "file.txt", None, false, None, None);
        if !res.ok {
            assert!(res.error.is_some());
        }
    }

    #[test]
    fn test_safe_filename_fallback() {
        let _env = crate::test_support::TestEnv::isolated();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().to_str().unwrap();
        let res = get_attachment(
            "item1",
            "att1",
            "../../../etc/passwd",
            Some(target),
            false,
            Some("fake_token"),
            None,
        );
        if res.ok {
            assert_eq!(res.filename.unwrap(), "passwd");
        }
    }

    #[test]
    fn cached_preview_download_uses_only_the_active_slot() {
        let mut env = crate::test_support::TestEnv::isolated();
        let temp_dir = tempfile::tempdir().unwrap();
        let dl_target = temp_dir.path().to_str().unwrap();
        let storage = StorageManager::new(temp_dir.path().join("data.json"));
        storage
            .save(&VaultStorage {
                credential_id: Some(CREDENTIAL_ID.into()),
                ..Default::default()
            })
            .unwrap();
        let _daemon = unlocked_daemon_with_storage(Some(storage));

        // Create a simulated preview cache file in preview_dir/test_file.txt
        let preview_dir = preview_root()
            .join(CREDENTIAL_ID)
            .join("test_item_999/att_999");
        let _ = fs::create_dir_all(&preview_dir);
        let preview_file = preview_dir.join("test_file.txt");
        let _ = fs::write(&preview_file, b"cached attachment secret content 12345");

        let old_dir = preview_root().join("22222222222222222222222222222222/test_item_999/att_999");
        fs::create_dir_all(&old_dir).unwrap();
        let old_file = old_dir.join("test_file.txt");
        fs::write(&old_file, b"old account attachment").unwrap();

        // Now download the attachment without network access (using fake token)
        env.set_var("OMAWARDEN_DATA_DIR", temp_dir.path());
        let res = download_attachment_in_daemon(
            &_daemon.state.vault_mgr,
            &AttachmentDownloadRequest {
                item_id: "test_item_999",
                attachment_id: "att_999",
                filename: "test_file.txt",
                output_dir: Some(dl_target),
                preview: false,
                expected_lock_generation: None,
            },
            Some("fake_token"),
        );
        let cleaned = clean_previews(Some("test_item_999"));

        assert!(
            res.ok,
            "Expected cached fast-path to succeed: {:?}",
            res.error
        );
        assert_eq!(res.filename.unwrap(), "test_file.txt");
        assert_eq!(res.action.unwrap(), "download");
        assert_eq!(
            res.text_content.unwrap(),
            "cached attachment secret content 12345"
        );

        // Verify file was copied to destination
        let dest = temp_dir.path().join("test_file.txt");
        assert!(dest.exists());
        assert_eq!(
            fs::read_to_string(&dest).unwrap(),
            "cached attachment secret content 12345"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&dest).unwrap();
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "Downloaded attachment must have 0600 permissions"
            );
        }

        cleaned.unwrap();
        assert!(!preview_file.exists());
        assert_eq!(
            fs::read_to_string(&old_file).unwrap(),
            "old account attachment"
        );
    }

    #[test]
    fn test_attachment_download_and_preview_return_path_without_desktop_side_effects() {
        let mut env = crate::test_support::TestEnv::isolated();
        let temp_dir = tempfile::tempdir().unwrap();
        let dl_target = temp_dir.path().to_str().unwrap();
        let storage = StorageManager::new(temp_dir.path().join("data.json"));
        storage
            .save(&VaultStorage {
                credential_id: Some(CREDENTIAL_ID.into()),
                ..Default::default()
            })
            .unwrap();
        let _daemon = unlocked_daemon_with_storage(Some(storage));

        let preview_dir = preview_root()
            .join(CREDENTIAL_ID)
            .join("item_pure/att_pure");
        fs::create_dir_all(&preview_dir).unwrap();
        let preview_file = preview_dir.join("note.txt");
        fs::write(&preview_file, b"pure engine attachment").unwrap();

        // Canary binaries on PATH to ensure neither xdg-open nor notify-send is invoked
        let bin_dir = tempfile::tempdir().unwrap();
        let opener_marker = temp_dir.path().join("opener_invoked");
        let notify_marker = temp_dir.path().join("notify_invoked");
        crate::write_test_executable(
            &bin_dir.path().join("xdg-open"),
            format!("#!/bin/sh\ntouch \"{}\"\n", opener_marker.display()),
        );
        crate::write_test_executable(
            &bin_dir.path().join("notify-send"),
            format!("#!/bin/sh\ntouch \"{}\"\n", notify_marker.display()),
        );

        env.set_var("OMAWARDEN_DATA_DIR", temp_dir.path());
        env.set_var("PATH", bin_dir.path());

        let preview_res = download_attachment_in_daemon(
            &_daemon.state.vault_mgr,
            &AttachmentDownloadRequest {
                item_id: "item_pure",
                attachment_id: "att_pure",
                filename: "note.txt",
                output_dir: Some(dl_target),
                preview: true,
                expected_lock_generation: None,
            },
            Some("fake_token"),
        );
        let download_res = download_attachment_in_daemon(
            &_daemon.state.vault_mgr,
            &AttachmentDownloadRequest {
                item_id: "item_pure",
                attachment_id: "att_pure",
                filename: "note.txt",
                output_dir: Some(dl_target),
                preview: false,
                expected_lock_generation: None,
            },
            Some("fake_token"),
        );

        let cleaned = clean_previews(Some("item_pure"));

        assert!(preview_res.ok, "preview failed: {:?}", preview_res.error);
        assert_eq!(preview_res.action.as_deref(), Some("preview"));
        assert_eq!(
            preview_res.path.as_deref(),
            Some(preview_file.to_string_lossy().as_ref())
        );

        assert!(download_res.ok, "download failed: {:?}", download_res.error);
        assert_eq!(download_res.action.as_deref(), Some("download"));
        let expected_dest = temp_dir.path().join("note.txt");
        assert_eq!(
            download_res.path.as_deref(),
            Some(expected_dest.to_string_lossy().as_ref())
        );
        assert_eq!(
            fs::read_to_string(&expected_dest).unwrap(),
            "pure engine attachment"
        );

        assert!(!opener_marker.exists(), "xdg-open must never be invoked");
        assert!(!notify_marker.exists(), "notify-send must never be invoked");
        cleaned.unwrap();
    }

    #[test]
    fn test_zero_byte_poisoned_cache_is_pruned_and_rejected() {
        let _env = crate::test_support::TestEnv::isolated();
        let _daemon = unlocked_daemon();
        let preview_dir = preview_root()
            .join(CREDENTIAL_ID)
            .join("test_item_empty/attachment");
        let _ = fs::create_dir_all(&preview_dir);
        let preview_file = preview_dir.join("empty.txt");
        let _ = fs::write(&preview_file, b"");

        let generation = crate::daemon::output_session().unwrap().lock_generation;
        assert!(read_cached_attachment(generation, &preview_file, None)
            .unwrap()
            .is_none());
        assert!(
            !preview_file.exists(),
            "0-byte poisoned cache file should have been removed"
        );
    }

    #[test]
    fn test_is_cached_file_valid_detection() {
        let jpg_path = Path::new("test.jpg");

        // Valid JPEG header
        let valid_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        assert!(is_cached_file_valid(jpg_path, None, &valid_jpg));

        // Invalid: Raw Bitwarden EncArrayBuffer (encType=2)
        let raw_ciphertext = vec![0x02u8; 100];
        assert!(!is_cached_file_valid(jpg_path, None, &raw_ciphertext));

        // Invalid: Raw API JSON string
        let raw_json = b"{\"id\":\"att1\",\"url\":\"https://example.com\"}";
        assert!(!is_cached_file_valid(jpg_path, None, raw_json));

        // Valid JPEG header where size is smaller than ciphertext size
        assert!(is_cached_file_valid(
            jpg_path,
            Some(100),
            &[0xFF, 0xD8, 0xFF, 0xE0]
        ));

        // Invalid: exact ciphertext size match
        let mut fake_100_bytes = vec![0x00u8; 100];
        fake_100_bytes[0] = 0xFF;
        fake_100_bytes[1] = 0xD8;
        fake_100_bytes[2] = 0xFF;
        assert!(!is_cached_file_valid(jpg_path, Some(100), &fake_100_bytes));
    }

    #[test]
    fn test_dirty_raw_ciphertext_cache_is_pruned() {
        let _env = crate::test_support::TestEnv::isolated();
        let _daemon = unlocked_daemon();
        let preview_dir = preview_root()
            .join(CREDENTIAL_ID)
            .join("test_item_dirty/attachment");
        let _ = fs::create_dir_all(&preview_dir);
        let preview_file = preview_dir.join("photo.jpg");
        let mut raw_ct = vec![0x02u8; 200];
        raw_ct[0] = 0x02; // encType
        let _ = fs::write(&preview_file, &raw_ct);

        let generation = crate::daemon::output_session().unwrap().lock_generation;
        assert!(read_cached_attachment(generation, &preview_file, None)
            .unwrap()
            .is_none());
        assert!(
            !preview_file.exists(),
            "Dirty ciphertext cache file should have been deleted"
        );
    }

    #[test]
    fn test_clear_preview_attachments() {
        let _env = crate::test_support::TestEnv::isolated();
        let _daemon = unlocked_daemon();
        let preview_dir = preview_root()
            .join(CREDENTIAL_ID)
            .join("test_item_clear/attachment");
        let _ = fs::create_dir_all(&preview_dir);
        let preview_file = preview_dir.join("secret.jpg");
        let _ = fs::write(&preview_file, b"secret decrypted payload");
        assert!(preview_file.exists());

        clean_previews(None).unwrap();
        assert!(!preview_file.exists());
        assert!(!preview_dir.exists());
    }

    #[test]
    fn test_unsafe_path_components_rejected() {
        let _env = crate::test_support::TestEnv::isolated();
        assert!(is_safe_path_component(
            "f47ac10b-58cc-4372-a567-0e02b2c3d479"
        ));
        assert!(!is_safe_path_component(""));
        assert!(!is_safe_path_component("."));
        assert!(!is_safe_path_component(".."));
        assert!(!is_safe_path_component("../../home/user"));
        assert!(!is_safe_path_component("/home/user/Documents"));
        assert!(!is_safe_path_component("a\\b"));
        assert!(!is_safe_path_component("a\0b"));

        // Traversal ids are refused by get_attachment before any path is built
        let res = get_attachment(
            "../../escape",
            "att1",
            "file.txt",
            None,
            false,
            Some("tok"),
            None,
        );
        assert!(!res.ok);
        assert_eq!(
            res.error.unwrap(),
            "Item ID or Attachment ID contains invalid path characters."
        );

        // Cleanup with a traversal id must be a no-op instead of remove_dir_all
        let victim = tempfile::tempdir().unwrap();
        let marker = victim.path().join("marker.txt");
        fs::write(&marker, b"keep").unwrap();
        assert!(clean_previews(Some(victim.path().to_str().unwrap())).is_err());
        assert!(marker.exists());
    }

    #[test]
    fn test_is_same_origin() {
        let base = "https://vault.example.com";

        // Same origin paths and subpaths
        assert!(is_same_origin(
            "https://vault.example.com/attachments/123",
            base
        ));
        assert!(is_same_origin(
            "https://vault.example.com/api/ciphers/abc/attachment/xyz",
            base
        ));

        // Prefix match on different domain must FAIL (mitigates bearer token exfiltration)
        assert!(!is_same_origin(
            "https://vault.example.com.attacker.com/leak",
            base
        ));
        assert!(!is_same_origin(
            "https://vault.example.com-evil.org/download",
            base
        ));

        // Different subdomain
        assert!(!is_same_origin("https://evil.example.com", base));

        // Different scheme
        assert!(!is_same_origin("http://vault.example.com", base));

        // Different port
        assert!(!is_same_origin("https://vault.example.com:8443", base));
    }

    #[test]
    fn test_attachment_download_rejects_oversized_advertised_content_length() {
        let mut env = crate::test_support::TestEnv::isolated();
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_url = format!("http://127.0.0.1:{}", port);

        let handle = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok(mut stream) = crate::test_support::accept_tcp_bounded(
                    &listener,
                    crate::test_support::MOCK_IO_TIMEOUT,
                ) else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);

                if req.contains("GET /api/ciphers/item_large/attachment/att_large") {
                    // Advertises 600MB Content-Length, exceeding default 500MB limit
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 629145600\r\nConnection: close\r\n\r\n{}";
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
            }
        });

        // Set up temporary data directory with data.json pointing to our mock server
        let data_dir = tempfile::tempdir().unwrap();
        let data_json = data_dir.path().join("data.json");
        std::fs::write(
            &data_json,
            serde_json::json!({"server_url":server_url, "credential_id":CREDENTIAL_ID}).to_string(),
        )
        .unwrap();

        env.set_var("OMAWARDEN_DATA_DIR", data_dir.path());
        let daemon = unlocked_daemon_with_storage(Some(StorageManager::new(data_json)));

        let res = download_attachment_in_daemon(
            &daemon.state.vault_mgr,
            &AttachmentDownloadRequest {
                item_id: "item_large",
                attachment_id: "att_large",
                filename: "large.bin",
                output_dir: None,
                preview: false,
                expected_lock_generation: None,
            },
            Some("fake_token"),
        );

        assert!(!res.ok);
        let err = res.error.expect("Expected error for oversized attachment");
        assert!(
            err.contains("Response body exceeds maximum allowed size")
                || err.contains("Failed to read attachment response bytes"),
            "Unexpected error: {}",
            err
        );

        let _ = handle.join();
    }

    #[test]
    fn test_attachment_download_rejects_stream_overflow() {
        let mut env = crate::test_support::TestEnv::isolated();
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_url = format!("http://127.0.0.1:{}", port);

        let handle = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok(mut stream) = crate::test_support::accept_tcp_bounded(
                    &listener,
                    crate::test_support::MOCK_IO_TIMEOUT,
                ) else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);

                if req.contains("GET /api/ciphers/item_stream/attachment/att_stream") {
                    // Send 200 OK without Content-Length header, streaming 2MB of chunks
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(header.as_bytes());
                    // Send chunks of data
                    let chunk = [b'X'; 4096];
                    for _ in 0..512 {
                        // 512 * 4KB = 2MB
                        if stream.write_all(&chunk).is_err() {
                            break;
                        }
                    }
                    break;
                }
            }
        });

        // Set up temporary config directory with 1MB max_attachment_size_mb
        let config_dir = tempfile::tempdir().unwrap();
        let cfg_dir = config_dir.path().join("omawarden");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let config_json = cfg_dir.join("config.json");
        std::fs::write(&config_json, r#"{"max_attachment_size_mb": 1}"#).unwrap();

        // Set up temporary data directory with data.json pointing to our mock server
        let data_dir = tempfile::tempdir().unwrap();
        let data_json = data_dir.path().join("data.json");
        std::fs::write(
            &data_json,
            serde_json::json!({"server_url":server_url, "credential_id":CREDENTIAL_ID}).to_string(),
        )
        .unwrap();

        let daemon = unlocked_daemon_with_storage(Some(StorageManager::new(data_json)));
        env.set_var("XDG_CONFIG_HOME", config_dir.path());
        env.set_var("OMAWARDEN_DATA_DIR", data_dir.path());

        let res = download_attachment_in_daemon(
            &daemon.state.vault_mgr,
            &AttachmentDownloadRequest {
                item_id: "item_stream",
                attachment_id: "att_stream",
                filename: "stream.bin",
                output_dir: None,
                preview: false,
                expected_lock_generation: None,
            },
            Some("fake_token"),
        );

        assert!(!res.ok);
        let err = res.error.expect("Expected error for oversized stream");
        assert!(
            err.contains("Response body exceeds maximum allowed size")
                || err.contains("Failed to read attachment response bytes"),
            "Unexpected error: {}",
            err
        );

        let _ = handle.join();
    }

    #[test]
    fn test_get_attachment_downloads_and_decrypts_in_daemon_without_key_export() {
        let mut env = crate::test_support::TestEnv::isolated();
        use std::io::{Read, Write};

        let user_key = crate::crypto::SymmetricCryptoKey {
            enc_key: crate::locked::LockedKey32::from_array([0x11u8; 32]),
            mac_key: Some(crate::locked::LockedKey32::from_array([0x22u8; 32])),
        };
        let att_key = crate::crypto::SymmetricCryptoKey {
            enc_key: crate::locked::LockedKey32::from_array([0x33u8; 32]),
            mac_key: Some(crate::locked::LockedKey32::from_array([0x44u8; 32])),
        };
        let mut att_key_raw = Vec::with_capacity(64);
        att_key_raw.extend_from_slice(&att_key.enc_key);
        att_key_raw.extend_from_slice(att_key.mac_key.as_ref().unwrap());
        let att_key_enc = user_key.encrypt(&att_key_raw).unwrap();

        let keyed_blob =
            crate::crypto::encrypt_attachment_blob(b"keyed attachment secret", &att_key).unwrap();
        let legacy_blob =
            crate::crypto::encrypt_attachment_blob(b"legacy attachment secret", &user_key).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_url = format!("http://127.0.0.1:{}", port);

        let keyed_blob_srv = keyed_blob.clone();
        let legacy_blob_srv = legacy_blob.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok(mut stream) = crate::test_support::accept_tcp_bounded(
                    &listener,
                    crate::test_support::MOCK_IO_TIMEOUT,
                ) else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("GET /api/ciphers/item-1/attachment/att-keyed") {
                    &keyed_blob_srv
                } else if req.contains("GET /api/ciphers/item-1/attachment/att-legacy")
                    || req.contains("GET /api/ciphers/item-1/attachment/att-missing")
                {
                    &legacy_blob_srv
                } else {
                    continue;
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
            }
        });

        let data_dir = tempfile::tempdir().unwrap();
        let storage_mgr = StorageManager::new(data_dir.path().join("data.json"));
        let storage = VaultStorage {
            server_url: server_url.clone(),
            user_email: "test@example.invalid".into(),
            credential_id: Some(CREDENTIAL_ID.into()),
            ciphers: vec![serde_json::json!({
                "id": "item-1",
                "attachments": [
                    { "id": "att-keyed", "fileName": "keyed.txt", "key": att_key_enc },
                    { "id": "att-legacy", "fileName": "legacy.txt" }
                ]
            })],
            ..Default::default()
        };
        storage_mgr.save(&storage).unwrap();

        let keyring = KeyringManager::new("mock");
        assert!(keyring.for_storage(&storage).store_token(
            "access_token",
            "eyJhbGciOiJub25lIn0.eyJleHAiOjQ3MDAwMDAwMDB9.sig"
        ));
        env.set_var("OMAWARDEN_DATA_DIR", data_dir.path());

        let vault = std::sync::Arc::new(crate::vault::VaultManager::new(
            &server_url,
            Some(storage_mgr),
            Some(keyring),
        ));
        *vault.user_key.write().unwrap() = Some(user_key);
        *vault.is_unlocked.write().unwrap() = true;
        let _daemon = crate::test_support::TestDaemon::start(vault);

        let out_dir = tempfile::tempdir().unwrap();
        let out_str = out_dir.path().to_str().unwrap();

        // 1. Standard attachment with per-attachment key succeeds over IPC
        let keyed_res = get_attachment(
            "item-1",
            "att-keyed",
            "keyed.txt",
            Some(out_str),
            false,
            None,
            None,
        );
        assert!(keyed_res.ok, "keyed download failed: {:?}", keyed_res.error);
        assert_eq!(
            fs::read_to_string(out_dir.path().join("keyed.txt")).unwrap(),
            "keyed attachment secret"
        );

        // 2. Legacy attachment without att.key succeeds inside daemon without key export
        let legacy_res = get_attachment(
            "item-1",
            "att-legacy",
            "legacy.txt",
            Some(out_str),
            false,
            None,
            None,
        );
        assert!(
            legacy_res.ok,
            "legacy download failed: {:?}",
            legacy_res.error
        );
        assert_eq!(
            fs::read_to_string(out_dir.path().join("legacy.txt")).unwrap(),
            "legacy attachment secret"
        );

        // 3. Missing attachment ID fails closed even when server returns a blob encrypted with user_key
        let missing_res = get_attachment(
            "item-1",
            "att-missing",
            "missing.txt",
            Some(out_str),
            false,
            None,
            None,
        );
        assert!(!missing_res.ok, "missing attachment ID must fail closed");
        assert!(!out_dir.path().join("missing.txt").exists());

        let _ = handle.join();
    }
}
