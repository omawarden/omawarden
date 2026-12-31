//! Daemon-owned Bitwarden **Send** mutations (Text Send create, edit,
//! remove-password, delete, and File Send v2 two-phase upload with rollback)
//! with in-place cache reconciliation.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::api::{ApiError, BitwardenApiClient, ClientContext};
use crate::attachment_write::{
    build_attachment_multipart_body, read_attachment_file_bounded, resolve_attachment_filename,
    upload_attachment_azure_with_config, AzureUploadConfig, FILE_UPLOAD_TYPE_AZURE,
    FILE_UPLOAD_TYPE_DIRECT,
};
use crate::capabilities::check_feature_gating;
use crate::crypto::{
    derive_send_key, encrypt_attachment_blob, generate_send_seed, hash_send_password,
    unwrap_send_seed, wrap_send_seed,
};
use crate::send::{decrypt_sync_send, SendItem, SendTargetResolution};
use crate::ssh_write::WriteError;
use crate::storage::VaultStorage;
use crate::vault::VaultManager;
use crate::vault_cache::{CacheSession, IndexUpdate};

/// Bitwarden Send type constant for Text Send (`type = 0`).
pub const SEND_TYPE_TEXT: u32 = 0;
/// Bitwarden Send type constant for File Send (`type = 1`).
pub const SEND_TYPE_FILE: u32 = 1;
/// Default and hard maximum File Send size in MiB (Bitwarden standard 100 MiB cap).
pub const DEFAULT_MAX_SEND_FILE_SIZE_MB: u64 = 100;
/// Bitwarden's maximum allowed Send deletion window (31 days).
pub const MAX_SEND_DELETION_DAYS: i64 = 31;
/// Default Send deletion window when omitted (7 days).
pub const DEFAULT_SEND_DELETION_DAYS: i64 = 7;

/// Computes the effective File Send size cap in MiB as `min(configured_mb, 100)`,
/// defaulting to 100 MiB when `configured_mb == 0`.
pub fn effective_max_send_file_size_mb(configured_mb: u64) -> u64 {
    if configured_mb == 0 {
        DEFAULT_MAX_SEND_FILE_SIZE_MB
    } else {
        configured_mb.min(DEFAULT_MAX_SEND_FILE_SIZE_MB)
    }
}

/// Parses a human duration shorthand (`<positive_int><m|h|d>`, e.g. `30m`, `24h`, `7d`).
pub fn parse_duration_shorthand(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    let Some(unit_char) = trimmed.chars().next_back() else {
        return Err(format!(
            "Invalid duration '{trimmed}'. Use <number><m|h|d> (e.g. 30m, 24h, 7d)."
        ));
    };
    let split_idx = trimmed.len() - unit_char.len_utf8();
    if split_idx == 0 {
        return Err(format!(
            "Invalid duration '{trimmed}'. Use <number><m|h|d> (e.g. 30m, 24h, 7d)."
        ));
    }
    let num_part = &trimmed[..split_idx];
    let value: i64 = num_part.parse().map_err(|_| {
        format!("Invalid duration '{trimmed}'. Use <number><m|h|d> (e.g. 30m, 24h, 7d).")
    })?;
    if value <= 0 {
        return Err(format!("Duration '{trimmed}' must be greater than zero."));
    }
    match unit_char {
        'm' | 'M' => Duration::try_minutes(value)
            .ok_or_else(|| format!("Duration '{trimmed}' is out of range.")),
        'h' | 'H' => Duration::try_hours(value)
            .ok_or_else(|| format!("Duration '{trimmed}' is out of range.")),
        'd' | 'D' => Duration::try_days(value)
            .ok_or_else(|| format!("Duration '{trimmed}' is out of range.")),
        _ => Err(format!(
            "Unsupported duration unit in '{trimmed}'. Use m (minutes), h (hours), or d (days)."
        )),
    }
}

/// Validates and resolves a Send `deletion_date` (default 7 days, fail-closed > 31 days or past).
pub fn resolve_deletion_date(
    delete_in: Option<&str>,
    deletion_date: Option<&str>,
    now: DateTime<Utc>,
) -> Result<String, String> {
    if delete_in.is_some() && deletion_date.is_some() {
        return Err("Cannot specify both --delete-in and --deletion-date.".to_string());
    }
    let max_dt = now + Duration::days(MAX_SEND_DELETION_DAYS);
    let target = if let Some(dur_str) = delete_in {
        let dur = parse_duration_shorthand(dur_str)?;
        now + dur
    } else if let Some(ts) = deletion_date {
        DateTime::parse_from_rfc3339(ts.trim())
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| {
                format!(
                    "Invalid RFC 3339 timestamp '{ts}' for deletion_date (e.g. 2026-12-30T00:00:00Z)."
                )
            })?
    } else {
        now + Duration::days(DEFAULT_SEND_DELETION_DAYS)
    };

    if target <= now {
        return Err("Send deletion_date must be in the future.".to_string());
    }
    if target > max_dt {
        return Err(format!(
            "Send deletion_date cannot exceed {MAX_SEND_DELETION_DAYS} days from now."
        ));
    }
    Ok(target.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Validates and resolves an optional Send `expiration_date` (must be in the future if provided).
pub fn resolve_optional_expiration_date(
    expires_in: Option<&str>,
    expiration_date: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<String>, String> {
    if expires_in.is_some() && expiration_date.is_some() {
        return Err("Cannot specify both --expires-in and --expiration-date.".to_string());
    }
    let target = if let Some(dur_str) = expires_in {
        let dur = parse_duration_shorthand(dur_str)?;
        Some(now + dur)
    } else if let Some(ts) = expiration_date {
        let dt = DateTime::parse_from_rfc3339(ts.trim())
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| {
                format!(
                    "Invalid RFC 3339 timestamp '{ts}' for expiration_date (e.g. 2026-12-25T00:00:00Z)."
                )
            })?;
        Some(dt)
    } else {
        None
    };

    if let Some(dt) = target {
        if dt <= now {
            return Err("Send expiration_date must be in the future.".to_string());
        }
        return Ok(Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true)));
    }
    Ok(None)
}

fn ambiguous_send_response(target: &str, candidates: &[crate::send::SendSummary]) -> Value {
    let ids: Vec<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
    json!({
        "ok": false,
        "ambiguous": true,
        "candidates": candidates,
        "error": format!(
            "Multiple Sends matched '{}': [{}]. Specify by ID or access_id.",
            target,
            ids.join(", ")
        ),
    })
}

fn contextualize_send_file_error(err: String) -> String {
    err.replace("Attachment", "File Send")
        .replace("attachment", "file send")
}

fn effective_server_url<'a>(storage: &'a VaultStorage, fallback: &'a str) -> &'a str {
    if storage.server_url.is_empty() {
        fallback
    } else {
        &storage.server_url
    }
}

impl VaultManager {
    pub(crate) fn create_text_send(
        &self,
        request: &Value,
        context: Option<&ClientContext>,
    ) -> Result<Value, WriteError> {
        let generation = self.lock_generation();
        let storage = self
            .storage_mgr
            .load_existing()
            .map_err(|_| WriteError::Rejected("Cannot read the vault cache.".into()))?;
        let server = effective_server_url(&storage, &self.server_url);
        let ignore_caps = request
            .get("ignore_server_capabilities")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        check_feature_gating(server, "bitwarden-send", ignore_caps)
            .map_err(WriteError::Rejected)?;

        let name = request
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            return Err(WriteError::Rejected("Send name cannot be empty.".into()));
        }

        let text = Zeroizing::new(
            request
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| WriteError::Rejected("Send text content is required.".into()))?
                .to_string(),
        );
        let text_hidden = request
            .get("hidden")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let notes = request
            .get("notes")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()));
        let password = match request.get("password") {
            Some(Value::String(s)) if s.is_empty() => {
                return Err(WriteError::Rejected(
                    "Send access password cannot be empty.".into(),
                ));
            }
            Some(Value::String(s)) => Some(Zeroizing::new(s.clone())),
            _ => None,
        };
        let disabled = request
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hide_email = request
            .get("hide_email")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_access_count = request.get("max_access_count").and_then(Value::as_u64);
        if max_access_count == Some(0) {
            return Err(WriteError::Rejected(
                "max_access_count must be greater than zero.".into(),
            ));
        }

        let now = Utc::now();
        let deletion_date = resolve_deletion_date(
            request.get("delete_in").and_then(Value::as_str),
            request.get("deletion_date").and_then(Value::as_str),
            now,
        )
        .map_err(WriteError::Rejected)?;
        let expiration_date = resolve_optional_expiration_date(
            request.get("expires_in").and_then(Value::as_str),
            request.get("expiration_date").and_then(Value::as_str),
            now,
        )
        .map_err(WriteError::Rejected)?;

        let payload = {
            let unlocked = self
                .is_unlocked
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            let active = self
                .storage
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            if !*unlocked
                || generation != self.lock_generation()
                || !active.same_active_slot(&storage)
            {
                return Err(WriteError::Rejected("Vault session changed.".into()));
            }
            drop(active);
            let key_guard = self
                .user_key
                .read()
                .map_err(|_| "Vault key unavailable".to_string())?;
            let user_key = key_guard
                .as_ref()
                .ok_or_else(|| "Vault is locked.".to_string())?;

            let seed = generate_send_seed();
            let send_key = derive_send_key(seed.as_slice())
                .map_err(|_| "Could not derive Send encryption key.".to_string())?;
            let wrapped_key = wrap_send_seed(seed.as_slice(), user_key)
                .map_err(|_| "Could not wrap Send key.".to_string())?;
            let enc_name = send_key
                .encrypt_string(&name)
                .map_err(|_| "Could not encrypt Send name.".to_string())?;
            let enc_text = send_key
                .encrypt_string(text.as_str())
                .map_err(|_| "Could not encrypt Send text.".to_string())?;
            let enc_notes = match notes.as_deref() {
                Some(n) => Some(
                    send_key
                        .encrypt_string(n.as_str())
                        .map_err(|_| "Could not encrypt Send notes.".to_string())?,
                ),
                None => None,
            };
            let pw_hash = match password.as_deref() {
                Some(pw) => Some(
                    hash_send_password(pw.as_str(), seed.as_slice())
                        .map_err(|_| "Could not hash Send password.".to_string())?,
                ),
                None => None,
            };

            json!({
                "type": SEND_TYPE_TEXT,
                "name": enc_name,
                "notes": enc_notes,
                "key": wrapped_key,
                "text": {
                    "text": enc_text,
                    "hidden": text_hidden,
                },
                "maxAccessCount": max_access_count,
                "expirationDate": expiration_date,
                "deletionDate": deletion_date,
                "password": pw_hash,
                "disabled": disabled,
                "hideEmail": hide_email,
            })
        };

        let raw_send = self.run_send_write_http(
            &storage,
            server,
            generation,
            context,
            "creating the Send",
            |client, token| client.create_send(token, &payload),
        )?;

        let id = raw_send
            .get("id")
            .or_else(|| raw_send.get("Id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(WriteError::Unknown)?;
        let decrypted = self
            .decrypt_send_with_active_key(&storage, generation, &raw_send)
            .ok_or(WriteError::Unknown)?;
        let cached = self.cache_upserted_send(&storage, generation, &raw_send, id, &decrypted);

        Ok(json!({
            "ok": true,
            "outcome": if cached { "saved" } else { "saved_needs_sync" },
            "send": decrypted,
            "lock_generation": generation,
        }))
    }

    pub(crate) fn create_file_send(
        &self,
        request: &Value,
        context: Option<&ClientContext>,
    ) -> Result<Value, WriteError> {
        let generation = self.lock_generation();
        let storage = self
            .storage_mgr
            .load_existing()
            .map_err(|_| WriteError::Rejected("Cannot read the vault cache.".into()))?;
        let server = effective_server_url(&storage, &self.server_url);
        let ignore_caps = request
            .get("ignore_server_capabilities")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        check_feature_gating(server, "bitwarden-send", ignore_caps)
            .map_err(WriteError::Rejected)?;

        let raw_file_path = request
            .get("file_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WriteError::Rejected("File Send requires a non-empty file_path.".into())
            })?;
        let file_path = std::path::PathBuf::from(raw_file_path);
        let resolved_file_name = resolve_attachment_filename(&file_path, None)
            .map_err(|e| WriteError::Rejected(contextualize_send_file_error(e)))?;

        let name = request
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| resolved_file_name.clone());

        let notes = request
            .get("notes")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()));
        let password = match request.get("password") {
            Some(Value::String(s)) if s.is_empty() => {
                return Err(WriteError::Rejected(
                    "Send access password cannot be empty.".into(),
                ));
            }
            Some(Value::String(s)) => Some(Zeroizing::new(s.clone())),
            _ => None,
        };
        let disabled = request
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hide_email = request
            .get("hide_email")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_access_count = request.get("max_access_count").and_then(Value::as_u64);
        if max_access_count == Some(0) {
            return Err(WriteError::Rejected(
                "max_access_count must be greater than zero.".into(),
            ));
        }

        let now = Utc::now();
        let deletion_date = resolve_deletion_date(
            request.get("delete_in").and_then(Value::as_str),
            request.get("deletion_date").and_then(Value::as_str),
            now,
        )
        .map_err(WriteError::Rejected)?;
        let expiration_date = resolve_optional_expiration_date(
            request.get("expires_in").and_then(Value::as_str),
            request.get("expiration_date").and_then(Value::as_str),
            now,
        )
        .map_err(WriteError::Rejected)?;

        // Enforce File Send size cap (min(config.max_attachment_size_mb, 100) MiB) with
        // regular-file check + metadata pre-check + Read::take(max + 1) TOCTOU guard.
        let cfg = crate::config::ConfigManager::default().load();
        let max_mb = effective_max_send_file_size_mb(cfg.max_attachment_size_mb);
        let max_bytes = max_mb * 1024 * 1024;
        let mut plaintext = read_attachment_file_bounded(&file_path, max_bytes)
            .map_err(|e| WriteError::Rejected(contextualize_send_file_error(e)))?;

        let (payload, enc_file_name, encrypted_blob) = {
            let unlocked = self
                .is_unlocked
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            let active = self
                .storage
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            if !*unlocked
                || generation != self.lock_generation()
                || !active.same_active_slot(&storage)
            {
                return Err(WriteError::Rejected("Vault session changed.".into()));
            }
            drop(active);
            let key_guard = self
                .user_key
                .read()
                .map_err(|_| "Vault key unavailable".to_string())?;
            let user_key = key_guard
                .as_ref()
                .ok_or_else(|| "Vault is locked.".to_string())?;

            let seed = generate_send_seed();
            let send_key = derive_send_key(seed.as_slice())
                .map_err(|_| "Could not derive Send encryption key.".to_string())?;
            let wrapped_key = wrap_send_seed(seed.as_slice(), user_key)
                .map_err(|_| "Could not wrap Send key.".to_string())?;
            let enc_name = send_key
                .encrypt_string(&name)
                .map_err(|_| "Could not encrypt Send name.".to_string())?;
            let enc_file_name = send_key
                .encrypt_string(&resolved_file_name)
                .map_err(|_| "Could not encrypt Send filename.".to_string())?;
            let enc_notes = match notes.as_deref() {
                Some(n) => Some(
                    send_key
                        .encrypt_string(n.as_str())
                        .map_err(|_| "Could not encrypt Send notes.".to_string())?,
                ),
                None => None,
            };
            let pw_hash = match password.as_deref() {
                Some(pw) => Some(
                    hash_send_password(pw.as_str(), seed.as_slice())
                        .map_err(|_| "Could not hash Send password.".to_string())?,
                ),
                None => None,
            };
            let encrypted_blob = encrypt_attachment_blob(&plaintext, &send_key)
                .map_err(|e| format!("Could not encrypt File Send payload: {e}"))?;
            // Immediately scrub plaintext buffer before any network I/O (Rule 6)
            plaintext.zeroize();
            drop(plaintext);

            let body = json!({
                "type": SEND_TYPE_FILE,
                "name": enc_name,
                "notes": enc_notes,
                "key": wrapped_key,
                "file": {
                    "fileName": enc_file_name,
                },
                "fileLength": encrypted_blob.len(),
                "maxAccessCount": max_access_count,
                "expirationDate": expiration_date,
                "deletionDate": deletion_date,
                "password": pw_hash,
                "disabled": disabled,
                "hideEmail": hide_email,
            });
            (body, enc_file_name, encrypted_blob)
        };

        let client = BitwardenApiClient::for_attachment_upload(server, context).map_err(|_| {
            WriteError::Rejected("Could not initialize the File Send HTTP client.".into())
        })?;
        let token = self.keyring_mgr.for_storage(&storage).access_token();
        let renew = || self.renew_for_account(&storage, context, generation);
        let mut token = match token.filter(|t| !crate::auth::is_jwt_expired(t)) {
            Some(t) => t,
            None => renew()?,
        };
        let mut renewed_after_rejection = false;
        let _pending = self
            .storage_mgr
            .begin_cipher_write()
            .map_err(|e| e.to_string())?;

        // Phase 1: Register File Send metadata via POST /api/sends/file/v2
        let init_resp = loop {
            self.ensure_write_session(&storage, generation, "creating the File Send")?;
            match client.create_file_send_v2(&token, &payload) {
                Err(ApiError::HttpStatus(reqwest::StatusCode::UNAUTHORIZED, _))
                    if !renewed_after_rejection =>
                {
                    renewed_after_rejection = true;
                    token = renew()?;
                }
                Err(ApiError::HttpStatus(reqwest::StatusCode::NOT_FOUND, _)) => {
                    return Err(WriteError::Rejected(
                        "Server does not support File Send v2 (POST /api/sends/file/v2 returned HTTP 404). Upgrade Bitwarden Server or Vaultwarden to a version supporting File Send v2."
                            .into(),
                    ));
                }
                result => break result?,
            }
        };

        let send_response = init_resp
            .get("sendResponse")
            .or_else(|| init_resp.get("SendResponse"))
            .cloned()
            .ok_or_else(|| {
                WriteError::Rejected("File Send v2 response did not include 'sendResponse'.".into())
            })?;
        let send_id = send_response
            .get("id")
            .or_else(|| send_response.get("Id"))
            .and_then(Value::as_str)
            .filter(|s| crate::attachment::is_safe_path_component(s))
            .ok_or_else(|| {
                WriteError::Rejected(
                    "File Send v2 response contained a missing or unsafe Send id.".into(),
                )
            })?
            .to_string();
        let file_id = send_response
            .get("file")
            .or_else(|| send_response.get("File"))
            .and_then(|f| f.get("id").or_else(|| f.get("Id")))
            .and_then(Value::as_str)
            .filter(|s| crate::attachment::is_safe_path_component(s))
            .unwrap_or("")
            .to_string();
        let upload_type = init_resp
            .get("fileUploadType")
            .or_else(|| init_resp.get("FileUploadType"))
            .and_then(Value::as_u64);
        let upload_url = init_resp
            .get("url")
            .or_else(|| init_resp.get("Url"))
            .and_then(Value::as_str)
            .unwrap_or("");

        // Phase 2: Upload encrypted binary blob (Direct or Azure)
        let phase2_result: Result<(), String> = match upload_type {
            Some(FILE_UPLOAD_TYPE_DIRECT) => {
                if file_id.is_empty() {
                    Err("File Send v2 Direct response did not include file.id.".to_string())
                } else {
                    let (content_type, body) =
                        build_attachment_multipart_body(&enc_file_name, &encrypted_blob);
                    let mut retried = false;
                    loop {
                        if self
                            .ensure_write_session(&storage, generation, "uploading File Send")
                            .is_err()
                        {
                            break Err("Session changed before uploading File Send.".to_string());
                        }
                        match client.upload_send_file_direct(
                            &token,
                            &send_id,
                            &file_id,
                            &content_type,
                            body.clone(),
                        ) {
                            Ok(()) => break Ok(()),
                            Err(ApiError::HttpStatus(reqwest::StatusCode::UNAUTHORIZED, _))
                                if !retried =>
                            {
                                retried = true;
                                match renew() {
                                    Ok(new_tok) => token = new_tok,
                                    Err(e) => break Err(e),
                                }
                            }
                            Err(err) => {
                                break Err(format!("Direct File Send upload failed: {err:?}"))
                            }
                        }
                    }
                }
            }
            Some(FILE_UPLOAD_TYPE_AZURE) => {
                let azure_cfg = AzureUploadConfig::for_api_origin(client.is_loopback_http_api());
                let mut token_for_renew = token.clone();
                let mut renew_sas = || -> Result<String, String> {
                    if file_id.is_empty() {
                        return Err(
                            "Cannot renew File Send Azure SAS URL without file.id.".to_string()
                        );
                    }
                    let mut retried = false;
                    loop {
                        match client.renew_send_file_upload_url(
                            &token_for_renew,
                            &send_id,
                            &file_id,
                        ) {
                            Ok(url) => return Ok(url),
                            Err(ApiError::HttpStatus(reqwest::StatusCode::UNAUTHORIZED, _))
                                if !retried =>
                            {
                                retried = true;
                                token_for_renew = renew()?;
                            }
                            Err(err) => {
                                return Err(format!("File Send SAS renewal failed: {err:?}"));
                            }
                        }
                    }
                };
                upload_attachment_azure_with_config(
                    &client,
                    upload_url,
                    &encrypted_blob,
                    azure_cfg,
                    &mut renew_sas,
                )
                .map_err(contextualize_send_file_error)
            }
            other => Err(format!(
                "Unsupported File Send upload type '{other:?}'. Expected Direct (0) or Azure (1)."
            )),
        };

        if let Err(upload_err) = phase2_result {
            // Best-effort rollback via DELETE /api/sends/{send_id} so no orphaned Send remains
            let rollback_res: Result<(), String> = match client.delete_send(&token, &send_id) {
                Ok(()) => Ok(()),
                Err(ApiError::HttpStatus(reqwest::StatusCode::UNAUTHORIZED, _)) => match renew() {
                    Ok(fresh) => client
                        .delete_send(&fresh, &send_id)
                        .map_err(|e| format!("{e:?}")),
                    Err(e) => Err(format!("token renewal failed during rollback: {e}")),
                },
                Err(e) => Err(format!("{e:?}")),
            };
            drop(_pending);
            return match rollback_res {
                Ok(()) => Err(WriteError::Rejected(format!(
                    "File Send upload failed (rolled back): {upload_err}"
                ))),
                Err(rb_err) => {
                    crate::log_warn!(
                        "omawarden:send",
                        "File Send rollback DELETE failed for id '{}': {}",
                        send_id,
                        rb_err
                    );
                    Err(WriteError::Rejected(format!(
                        "File Send upload failed ({upload_err}); rollback DELETE also failed ({rb_err}) — an incomplete File Send record may remain on the server."
                    )))
                }
            };
        }

        drop(_pending);

        let decrypted = self
            .decrypt_send_with_active_key(&storage, generation, &send_response)
            .ok_or(WriteError::Unknown)?;
        let cached =
            self.cache_upserted_send(&storage, generation, &send_response, &send_id, &decrypted);

        Ok(json!({
            "ok": true,
            "outcome": if cached { "saved" } else { "saved_needs_sync" },
            "send": decrypted,
            "lock_generation": generation,
        }))
    }

    pub(crate) fn edit_send(
        &self,
        request: &Value,
        context: Option<&ClientContext>,
    ) -> Result<Value, WriteError> {
        let generation = self.lock_generation();
        let storage = self
            .storage_mgr
            .load_existing()
            .map_err(|_| WriteError::Rejected("Cannot read the vault cache.".into()))?;
        let server = effective_server_url(&storage, &self.server_url);
        let ignore_caps = request
            .get("ignore_server_capabilities")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        check_feature_gating(server, "bitwarden-send", ignore_caps)
            .map_err(WriteError::Rejected)?;

        let target = request
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let existing = match self.resolve_send(target).map_err(WriteError::Rejected)? {
            SendTargetResolution::Exact(item) => *item,
            SendTargetResolution::Ambiguous(candidates) => {
                return Ok(ambiguous_send_response(target, &candidates));
            }
            SendTargetResolution::NotFound(err) => return Err(WriteError::Rejected(err)),
        };

        let raw_existing = storage
            .sends
            .iter()
            .find(|s| {
                s.get("id")
                    .or_else(|| s.get("Id"))
                    .and_then(Value::as_str)
                    == Some(existing.id.as_str())
            })
            .cloned()
            .ok_or_else(|| {
                WriteError::Rejected(format!(
                    "Send '{}' is missing from local encrypted storage. Run 'omawarden vault sync' first.",
                    existing.id
                ))
            })?;

        let new_name = request
            .get("name")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());
        if let Some(ref n) = new_name {
            if n.is_empty() {
                return Err(WriteError::Rejected("Send name cannot be empty.".into()));
            }
        }
        let new_text = request
            .get("text")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_string()));
        if new_text.is_some() && existing.send_type != SEND_TYPE_TEXT {
            return Err(WriteError::Rejected(
                "Cannot edit text content on a File Send.".into(),
            ));
        }
        let new_hidden = request.get("hidden").and_then(Value::as_bool);
        let clear_notes = request
            .get("clear_notes")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let new_notes = request
            .get("notes")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_string()));
        let new_password = match request.get("password") {
            Some(Value::String(s)) if s.is_empty() => {
                return Err(WriteError::Rejected(
                    "Send access password cannot be empty. Use 'omawarden send remove-password' to remove it."
                        .into(),
                ));
            }
            Some(Value::String(s)) => Some(Zeroizing::new(s.clone())),
            _ => None,
        };
        let new_disabled = request.get("disabled").and_then(Value::as_bool);
        let new_hide_email = request.get("hide_email").and_then(Value::as_bool);
        let clear_max_access = request
            .get("clear_max_access_count")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let new_max_access = request.get("max_access_count").and_then(Value::as_u64);
        if new_max_access == Some(0) {
            return Err(WriteError::Rejected(
                "max_access_count must be greater than zero.".into(),
            ));
        }

        let now = Utc::now();
        let delete_in = request.get("delete_in").and_then(Value::as_str);
        let deletion_date_arg = request.get("deletion_date").and_then(Value::as_str);
        let final_deletion_date = if delete_in.is_some() || deletion_date_arg.is_some() {
            resolve_deletion_date(delete_in, deletion_date_arg, now)
                .map_err(WriteError::Rejected)?
        } else {
            existing.deletion_date.clone()
        };

        let clear_expiration = request
            .get("clear_expiration")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let expires_in = request.get("expires_in").and_then(Value::as_str);
        let expiration_date_arg = request.get("expiration_date").and_then(Value::as_str);
        let final_expiration_date = if clear_expiration {
            None
        } else if expires_in.is_some() || expiration_date_arg.is_some() {
            resolve_optional_expiration_date(expires_in, expiration_date_arg, now)
                .map_err(WriteError::Rejected)?
        } else {
            existing.expiration_date.clone()
        };

        let final_max_access = if clear_max_access {
            None
        } else {
            new_max_access.or(existing.max_access_count)
        };
        let final_disabled = new_disabled.unwrap_or(existing.disabled);
        let final_hide_email = new_hide_email.unwrap_or(existing.hide_email);

        let payload = {
            let unlocked = self
                .is_unlocked
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            let active = self
                .storage
                .read()
                .map_err(|_| "Vault state unavailable".to_string())?;
            if !*unlocked
                || generation != self.lock_generation()
                || !active.same_active_slot(&storage)
            {
                return Err(WriteError::Rejected("Vault session changed.".into()));
            }
            drop(active);
            let key_guard = self
                .user_key
                .read()
                .map_err(|_| "Vault key unavailable".to_string())?;
            let user_key = key_guard
                .as_ref()
                .ok_or_else(|| "Vault is locked.".to_string())?;

            let existing_enc_key = raw_existing
                .get("key")
                .or_else(|| raw_existing.get("Key"))
                .and_then(Value::as_str)
                .ok_or_else(|| WriteError::Rejected("Existing Send is missing its key.".into()))?;
            let seed = unwrap_send_seed(existing_enc_key, user_key)
                .map_err(|e| WriteError::Rejected(format!("Cannot unwrap Send key: {e}")))?;
            let send_key = derive_send_key(seed.as_slice())
                .map_err(|_| "Could not derive Send encryption key.".to_string())?;

            let enc_name = match new_name {
                Some(n) => send_key
                    .encrypt_string(&n)
                    .map_err(|_| "Could not encrypt Send name.".to_string())?,
                None => raw_existing
                    .get("name")
                    .or_else(|| raw_existing.get("Name"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| {
                        WriteError::Rejected("Existing Send is missing its encrypted name.".into())
                    })?,
            };

            let enc_notes: Option<String> = if clear_notes {
                None
            } else if let Some(n) = new_notes {
                if n.is_empty() {
                    None
                } else {
                    Some(
                        send_key
                            .encrypt_string(n.as_str())
                            .map_err(|_| "Could not encrypt Send notes.".to_string())?,
                    )
                }
            } else {
                raw_existing
                    .get("notes")
                    .or_else(|| raw_existing.get("Notes"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            };

            let pw_hash = match new_password.as_deref() {
                Some(pw) => Some(
                    hash_send_password(pw.as_str(), seed.as_slice())
                        .map_err(|_| "Could not hash Send password.".to_string())?,
                ),
                None => None,
            };

            let mut body = json!({
                "type": existing.send_type,
                "name": enc_name,
                "notes": enc_notes,
                "key": existing_enc_key,
                "maxAccessCount": final_max_access,
                "expirationDate": final_expiration_date,
                "deletionDate": final_deletion_date,
                "password": pw_hash,
                "disabled": final_disabled,
                "hideEmail": final_hide_email,
            });

            if existing.send_type == SEND_TYPE_TEXT {
                let enc_text = match new_text {
                    Some(t) => send_key
                        .encrypt_string(t.as_str())
                        .map_err(|_| "Could not encrypt Send text.".to_string())?,
                    None => raw_existing
                        .get("text")
                        .or_else(|| raw_existing.get("Text"))
                        .and_then(|t| t.get("text").or_else(|| t.get("Text")))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .unwrap_or_default(),
                };
                let hidden =
                    new_hidden.unwrap_or_else(|| existing.text.as_ref().is_some_and(|t| t.hidden));
                body["text"] = json!({
                    "text": enc_text,
                    "hidden": hidden,
                });
            } else if let Some(file_obj) = raw_existing
                .get("file")
                .or_else(|| raw_existing.get("File"))
            {
                body["file"] = file_obj.clone();
            }

            body
        };

        let raw_send = self.run_send_write_http(
            &storage,
            server,
            generation,
            context,
            "editing the Send",
            |client, token| client.update_send(token, &existing.id, &payload),
        )?;

        let decrypted = self
            .decrypt_send_with_active_key(&storage, generation, &raw_send)
            .ok_or(WriteError::Unknown)?;
        let cached =
            self.cache_upserted_send(&storage, generation, &raw_send, &existing.id, &decrypted);

        Ok(json!({
            "ok": true,
            "outcome": if cached { "saved" } else { "saved_needs_sync" },
            "send": decrypted,
            "lock_generation": generation,
        }))
    }

    pub(crate) fn remove_send_password(
        &self,
        request: &Value,
        context: Option<&ClientContext>,
    ) -> Result<Value, WriteError> {
        let generation = self.lock_generation();
        let storage = self
            .storage_mgr
            .load_existing()
            .map_err(|_| WriteError::Rejected("Cannot read the vault cache.".into()))?;
        let server = effective_server_url(&storage, &self.server_url);
        let ignore_caps = request
            .get("ignore_server_capabilities")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        check_feature_gating(server, "bitwarden-send", ignore_caps)
            .map_err(WriteError::Rejected)?;

        let target = request
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let existing = match self.resolve_send(target).map_err(WriteError::Rejected)? {
            SendTargetResolution::Exact(item) => *item,
            SendTargetResolution::Ambiguous(candidates) => {
                return Ok(ambiguous_send_response(target, &candidates));
            }
            SendTargetResolution::NotFound(err) => return Err(WriteError::Rejected(err)),
        };

        let raw_send = self.run_send_write_http(
            &storage,
            server,
            generation,
            context,
            "removing the Send password",
            |client, token| client.remove_send_password(token, &existing.id),
        )?;

        let decrypted = self
            .decrypt_send_with_active_key(&storage, generation, &raw_send)
            .ok_or(WriteError::Unknown)?;
        let cached =
            self.cache_upserted_send(&storage, generation, &raw_send, &existing.id, &decrypted);

        Ok(json!({
            "ok": true,
            "outcome": if cached { "saved" } else { "saved_needs_sync" },
            "send": decrypted,
        }))
    }

    pub(crate) fn delete_send(
        &self,
        request: &Value,
        context: Option<&ClientContext>,
    ) -> Result<Value, WriteError> {
        let generation = self.lock_generation();
        let storage = self
            .storage_mgr
            .load_existing()
            .map_err(|_| WriteError::Rejected("Cannot read the vault cache.".into()))?;
        let server = effective_server_url(&storage, &self.server_url);
        let ignore_caps = request
            .get("ignore_server_capabilities")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        check_feature_gating(server, "bitwarden-send", ignore_caps)
            .map_err(WriteError::Rejected)?;

        let target = request
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let existing = match self.resolve_send(target).map_err(WriteError::Rejected)? {
            SendTargetResolution::Exact(item) => *item,
            SendTargetResolution::Ambiguous(candidates) => {
                return Ok(ambiguous_send_response(target, &candidates));
            }
            SendTargetResolution::NotFound(err) => return Err(WriteError::Rejected(err)),
        };

        self.run_send_write_http(
            &storage,
            server,
            generation,
            context,
            "deleting the Send",
            |client, token| client.delete_send(token, &existing.id),
        )?;

        let cached = self.cache_deleted_send(&storage, generation, &existing.id);
        Ok(json!({
            "ok": true,
            "outcome": if cached { "deleted" } else { "deleted_needs_sync" },
            "id": existing.id,
            "name": existing.name,
        }))
    }

    fn run_send_write_http<T, F>(
        &self,
        storage: &VaultStorage,
        server: &str,
        generation: u64,
        context: Option<&ClientContext>,
        action_desc: &str,
        mut call: F,
    ) -> Result<T, WriteError>
    where
        F: FnMut(&BitwardenApiClient, &str) -> Result<T, ApiError>,
    {
        let client = BitwardenApiClient::for_attachment_upload(server, context).map_err(|_| {
            WriteError::Rejected("Could not initialize the File Send HTTP client.".into())
        })?;
        let token = self.keyring_mgr.for_storage(storage).access_token();
        let renew = || self.renew_for_account(storage, context, generation);
        let mut token = match token.filter(|t| !crate::auth::is_jwt_expired(t)) {
            Some(t) => t,
            None => renew()?,
        };
        let mut renewed_after_rejection = false;
        let _pending = self
            .storage_mgr
            .begin_cipher_write()
            .map_err(|e| e.to_string())?;

        loop {
            self.ensure_write_session(storage, generation, action_desc)?;
            match call(&client, &token) {
                Err(ApiError::HttpStatus(reqwest::StatusCode::UNAUTHORIZED, _))
                    if !renewed_after_rejection =>
                {
                    renewed_after_rejection = true;
                    token = renew()?;
                }
                result => return Ok(result?),
            }
        }
    }

    fn ensure_write_session(
        &self,
        storage: &VaultStorage,
        generation: u64,
        action_desc: &str,
    ) -> Result<(), WriteError> {
        let same_account = self
            .storage_mgr
            .load_existing()
            .is_ok_and(|s| s.same_active_slot(storage));
        let current = self
            .is_unlocked
            .read()
            .is_ok_and(|unlocked| *unlocked && self.lock_generation() == generation);
        if !same_account || !current {
            return Err(WriteError::Rejected(format!(
                "Session changed before {action_desc}."
            )));
        }
        Ok(())
    }

    fn decrypt_send_with_active_key(
        &self,
        storage: &VaultStorage,
        generation: u64,
        raw_send: &Value,
    ) -> Option<SendItem> {
        if self.lock_generation() != generation {
            return None;
        }
        let key_guard = self.user_key.read().ok()?;
        let user_key = key_guard.as_ref()?;
        let base_url = self.effective_base_url(storage);
        decrypt_sync_send(raw_send, user_key, &base_url)
    }

    fn cache_upserted_send(
        &self,
        account: &VaultStorage,
        generation: u64,
        raw_send: &Value,
        id: &str,
        decrypted: &SendItem,
    ) -> bool {
        let Ok(base) = self.storage_mgr.snapshot() else {
            return false;
        };
        if !base.storage.same_active_slot(account) {
            return false;
        }
        let mut updated = base.storage.clone();
        updated
            .sends
            .retain(|s| s.get("id").or_else(|| s.get("Id")).and_then(Value::as_str) != Some(id));
        updated.sends.push(raw_send.clone());
        let session = CacheSession {
            generation,
            unlocked: true,
        };
        self.commit_cache(
            &base,
            updated,
            IndexUpdate::UpsertSend(Box::new(decrypted.clone())),
            session,
        )
        .is_ok()
    }

    fn cache_deleted_send(&self, account: &VaultStorage, generation: u64, id: &str) -> bool {
        let Ok(base) = self.storage_mgr.snapshot() else {
            return false;
        };
        if !base.storage.same_active_slot(account) {
            return false;
        }
        let mut updated = base.storage.clone();
        updated
            .sends
            .retain(|s| s.get("id").or_else(|| s.get("Id")).and_then(Value::as_str) != Some(id));
        let session = CacheSession {
            generation,
            unlocked: true,
        };
        self.commit_cache(
            &base,
            updated,
            IndexUpdate::RemoveSend(id.to_string()),
            session,
        )
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_date_validation_enforces_default_future_and_31_day_cap() {
        let now = DateTime::parse_from_rfc3339("2026-12-23T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // Default is 7 days
        let def = resolve_deletion_date(None, None, now).unwrap();
        assert_eq!(def, "2026-12-30T12:00:00Z");

        // Valid shorthands
        assert_eq!(
            resolve_deletion_date(Some("30m"), None, now).unwrap(),
            "2026-12-23T12:30:00Z"
        );
        assert_eq!(
            resolve_deletion_date(Some("24h"), None, now).unwrap(),
            "2026-12-24T12:00:00Z"
        );
        assert_eq!(
            resolve_deletion_date(Some("31d"), None, now).unwrap(),
            "2027-01-23T12:00:00Z"
        );

        // Exceeds 31 days -> fail closed
        assert!(resolve_deletion_date(Some("32d"), None, now).is_err());
        // Zero / negative / invalid / multi-byte UTF-8 -> fail closed without panicking
        assert!(resolve_deletion_date(Some("0d"), None, now).is_err());
        assert!(resolve_deletion_date(Some("-1d"), None, now).is_err());
        assert!(resolve_deletion_date(Some("7w"), None, now).is_err());
        assert!(resolve_deletion_date(Some("7天"), None, now).is_err());
        assert!(resolve_deletion_date(Some("1é"), None, now).is_err());
        assert!(resolve_deletion_date(Some("天"), None, now).is_err());
        // Past RFC 3339 -> fail closed
        assert!(resolve_deletion_date(None, Some("2026-12-23T11:59:59Z"), now).is_err());
        // Both specified -> fail closed
        assert!(resolve_deletion_date(Some("1d"), Some("2026-12-24T12:00:00Z"), now).is_err());
    }
}
