use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

/// Maximum allowed length (in bytes) of a single line-delimited JSON request
/// received on the daemon Unix socket. Matches `MAX_SYNC_BODY_SIZE` (64 MiB),
/// leaving headroom above `MAX_IMPORT_FILE_BYTES` (50 MiB) for JSON escaping
/// while bounding allocation from a hostile or buggy local peer.
pub(crate) const MAX_DAEMON_REQUEST_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
enum BoundedLine {
    Ok(zeroize::Zeroizing<String>),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: u64) -> std::io::Result<BoundedLine> {
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    let n = reader
        .take(max_bytes.saturating_add(1))
        .read_until(b'\n', &mut raw)?;
    if n as u64 > max_bytes {
        return Ok(BoundedLine::TooLarge);
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Ok(zeroize::Zeroizing::new(text)))
}

use super::protocol::{
    get_socket_path, CURRENT_PROTOCOL_VERSION, CURRENT_SCHEMA_VERSION, DAEMON_CAPABILITIES,
};
use super::server::{get_peer_pid, verify_peer_credentials};
use super::state::{should_touch_activity, DaemonState};

fn parse_expected_lock_generation(req: &Value) -> Option<u64> {
    req.get("expected_lock_generation").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
    })
}

/// Fail closed only for successful plaintext responses. An error envelope carries
/// no plaintext, so keep the engine's original diagnostic instead of masking it.
pub(crate) fn write_plaintext_response(
    stream: &mut dyn Write,
    response: &Value,
    session_changed: bool,
) {
    if session_changed && response.get("ok").and_then(Value::as_bool) == Some(true) {
        let _ = writeln!(
            stream,
            "{}",
            json!({
                "ok": false,
                "error": "Vault session changed.",
                "protocol_version": CURRENT_PROTOCOL_VERSION
            })
        );
    } else {
        let _ = writeln!(stream, "{}", response);
    }
}

pub fn handle_client(stream: UnixStream, state: Arc<DaemonState>) -> std::io::Result<()> {
    let peer_pid = get_peer_pid(&stream).ok();
    handle_client_with_peer(stream, state, peer_pid)
}

pub fn handle_client_with_peer(
    mut stream: UnixStream,
    state: Arc<DaemonState>,
    peer_pid: Option<u32>,
) -> std::io::Result<()> {
    if let Err(e) = verify_peer_credentials(&stream) {
        crate::log_error!(
            "omawarden:daemon",
            "Client connection rejected: peer credential check failed: {}",
            e
        );
        let err = json!({ "ok": false, "error": "Access denied: client UID mismatch" });
        let _ = writeln!(stream, "{}", err);
        return Ok(());
    }

    let mut reader = BufReader::new(stream.try_clone()?);
    let line = match read_bounded_line(&mut reader, MAX_DAEMON_REQUEST_BYTES)? {
        BoundedLine::Ok(line) => line,
        BoundedLine::TooLarge => {
            crate::log_error!(
                "omawarden:daemon",
                "Client request rejected: payload exceeds {} bytes limit",
                MAX_DAEMON_REQUEST_BYTES
            );
            let err = json!({
                "ok": false,
                "error": format!(
                    "Request exceeds maximum allowed size of {} bytes.",
                    MAX_DAEMON_REQUEST_BYTES
                ),
                "protocol_version": CURRENT_PROTOCOL_VERSION
            });
            let _ = writeln!(stream, "{}", err);
            return Ok(());
        }
    };

    if line.trim().is_empty() {
        return Ok(());
    }

    let req: Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(_) => {
            let err = json!({ "ok": false, "error": "Malformed JSON request" });
            let _ = writeln!(stream, "{}", err);
            return Ok(());
        }
    };

    drop(line);
    let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
    if action == "prepare_account_login" {
        return crate::account_activation::serve(&state, &mut stream, &mut reader, &req);
    }
    drop(reader);
    if action == "output_generation" {
        return writeln!(stream, "{}", json!(state.vault_mgr.output_session()));
    }
    let session = state.vault_mgr.cache_session().ok();
    let is_unlocked = session.is_some_and(|s| s.unlocked);

    let reads_plaintext = matches!(
        action,
        "list"
            | "search"
            | "get_item"
            | "vault_get"
            | "vault_export"
            | "vault_import"
            | "get_ssh_key"
            | "attachment_download"
            | "folder_list"
            | "org_list"
            | "send_list"
            | "send_get"
    ) || (action == "totp"
        && (req.get("query").is_some() || req.get("id").is_some()));
    let is_privileged = reads_plaintext
        || matches!(
            action,
            "ssh_key_create"
                | "ssh_key_create_v2"
                | "cipher_create"
                | "cipher_update"
                | "cipher_delete"
                | "cipher_delete_trash"
                | "cipher_restore"
                | "cipher_share"
                | "cipher_collections"
                | "cipher_resolve"
                | "folder_create"
                | "folder_update"
                | "folder_delete"
                | "folder_resolve"
                | "attachment_upload"
                | "attachment_delete"
                | "send_create"
                | "send_edit"
                | "send_remove_password"
                | "send_delete"
                | "sync"
        )
        || ((action == "stop" || action == "set_auto_lock") && is_unlocked);

    if is_privileged && !is_unlocked {
        if action == "ssh_key_create_v2" || action == "cipher_create" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before creating a cipher.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_update" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before editing a cipher.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_delete" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before deleting a cipher.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_delete_trash" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before permanently deleting a cipher from trash.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_restore" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before restoring a cipher.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_share" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before sharing a cipher.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_collections" {
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": "Unlock the vault before updating cipher collections.",
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        if action == "cipher_resolve" {
            let verb = match req.get("purpose").and_then(Value::as_str) {
                Some("edit") | Some("editing") => "editing",
                Some("restore") | Some("restoring") => "restoring",
                Some("share") | Some("sharing") => "sharing",
                Some("collections") | Some("updating collections") => "updating collections on",
                _ => "deleting",
            };
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": false,
                    "outcome": "rejected",
                    "error": format!("Unlock the vault before {verb} a cipher."),
                    "protocol_version": CURRENT_PROTOCOL_VERSION
                })
            )?;
            return Ok(());
        }
        let _ = writeln!(
            stream,
            "{}",
            json!({
                "ok": false,
                "error": "Vault is locked. Please unlock the vault first.",
                "protocol_version": CURRENT_PROTOCOL_VERSION
            })
        );
        return Ok(());
    }
    if matches!(
        action,
        "attachment_download" | "attachment_upload" | "attachment_delete"
    ) && req.get("expected_lock_generation").is_some()
        && session.is_none_or(|s| parse_expected_lock_generation(&req) != Some(s.generation))
    {
        return writeln!(
            stream,
            "{}",
            json!({
                "ok": false,
                "error": "Vault session changed.",
                "protocol_version": CURRENT_PROTOCOL_VERSION
            })
        );
    }

    if should_touch_activity(action, &req) {
        state.touch_activity();
    }

    let client_context: Option<crate::api::ClientContext> = req
        .get("client")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .filter(|c: &crate::api::ClientContext| c.is_valid());

    let mut response = match action {
        "ping" => json!({
            "ok": true,
            "pong": true,
            "protocol_version": CURRENT_PROTOCOL_VERSION,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "capabilities": DAEMON_CAPABILITIES,
            "ssh_write_receipt": true,
            "account_activation_v1": true,
            "shared_lock_epoch": true,
            "unlock_context": state.vault_mgr.unlock_context(),
            "version": crate::ENGINE_VERSION,
            "commit": crate::GIT_HASH,
            "unlocked": is_unlocked,
            "quick_unlock": state.quick_unlock_ready(),
            // The daemon's cached setting, so `auth quick-unlock-check` can
            // report enabled/available from one source instead of the CLI
            // re-reading config.json (two sources that can disagree).
            "quick_unlock_enabled": state.quick_unlock_enabled(),
            // False means mlock failed at least once: the retained key sits
            // in unlocked memory (degraded, must be discoverable).
            "memory_locked": !crate::locked::mlock_fallback_active(),
        }),
        "stop" => {
            // Dual-tier authorization boundaries (ADR-0028):
            // 1. Host-Guarded In-Process Boundary:
            //    When hosted in-process inside an external application (e.g. GUI shell),
            //    daemon lifecycle is owned exclusively by that host process. External callers
            //    (detected via kernel SO_PEERCRED PID != current PID) are strictly rejected,
            //    even if `admin: true` is supplied.
            // 2. Standalone Same-UID Explicit-Intent Boundary:
            //    Standalone daemons serve all clients operating under the user's desktop UID.
            //    Normal cooperative clients (sync, search, totp) must not terminate the daemon.
            //    External callers must supply explicit administrative intent (`admin: true`),
            //    which is satisfied by the dedicated administrative CLI (`omawarden daemon stop`).
            // 3. Fail-Closed:
            //    If peer_pid is None (kernel error or unsupported platform), external callers
            //    fail closed (in-process denies all; standalone requires admin: true).
            let is_same_process = peer_pid.is_some_and(|pid| pid == std::process::id());
            let is_admin = req.get("admin").and_then(Value::as_bool).unwrap_or(false);

            if state.is_in_process() && !is_same_process {
                crate::log_warn!(
                    "omawarden:daemon",
                    "Rejected stop request from external PID {:?}: daemon is hosted in-process",
                    peer_pid
                );
                let _ = writeln!(
                    stream,
                    "{}",
                    json!({
                        "ok": false,
                        "error": "Access denied: cannot terminate in-process daemon hosted by an external application",
                        "protocol_version": CURRENT_PROTOCOL_VERSION
                    })
                );
                return Ok(());
            }

            if !is_same_process && !is_admin {
                crate::log_warn!(
                    "omawarden:daemon",
                    "Rejected unauthorized stop request from external PID {:?}: missing admin: true",
                    peer_pid
                );
                let _ = writeln!(
                    stream,
                    "{}",
                    json!({
                        "ok": false,
                        "error": "Access denied: stopping the daemon requires explicit administrative authorization (admin: true)",
                        "protocol_version": CURRENT_PROTOCOL_VERSION
                    })
                );
                return Ok(());
            }

            state.lock();
            crate::ssh_agent::stop(&state);
            let sock_path = state
                .socket_path
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(get_socket_path);
            let _ = fs::remove_file(&sock_path);
            let _ = writeln!(
                stream,
                "{}",
                json!({ "ok": true, "protocol_version": CURRENT_PROTOCOL_VERSION })
            );
            let _ = stream.flush();
            state.shutdown.trigger();
            return Ok(());
        }
        "status" => state.vault_mgr.get_status(),
        // SSH agent confirmations: the overlay lists pending prompts and answers them.
        "ssh_agent_apply" => {
            let ignore_caps = req
                .get("ignore_server_capabilities")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match crate::ssh_agent::apply_with_options(&state, ignore_caps) {
                Ok(_) => json!({ "ok": true, "running": crate::ssh_agent::is_running(&state) }),
                Err(e) => json!({ "ok": false, "error": format!("SSH agent: {e}") }),
            }
        }
        "ssh_agent_status" => json!({
            "ok": true,
            "running": crate::ssh_agent::is_running(&state),
            "socket": crate::ssh_agent::socket_path(),
        }),
        "ssh_agent_pending" => json!({ "ok": true, "prompts": state.ssh_agent.pending() }),
        "ssh_agent_reply" => {
            let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let decision = crate::ssh_agent::Decision {
                approve: req
                    .get("approve")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            json!({ "ok": true, "delivered": state.ssh_agent.reply(id, decision) })
        }
        "unlock" => {
            let pwd = req.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let result = match (
                req.get("expected_unlock_context"),
                req.get("expected_credential_id"),
            ) {
                (Some(Value::String(context)), Some(Value::String(id))) => {
                    state.unlock_in_context(pwd, context, Some(id))
                }
                (Some(Value::String(context)), None) => state.unlock_in_context(pwd, context, None),
                (None, None) => state.unlock(pwd),
                _ => Err("Invalid unlock context".into()),
            };
            match result {
                Ok(count) => json!({
                    "ok": true,
                    "status": "unlocked",
                    "items_count": count,
                }),
                Err(e) => json!({ "ok": false, "status": "locked", "error": e }),
            }
        }
        // ADR-0025: system-authentication re-unlock from the retained key.
        "quick_unlock" => match state.perform_quick_unlock() {
            Ok(count) => json!({
                "ok": true,
                "status": "unlocked",
                "items_count": count,
            }),
            Err(reason) => json!({ "ok": false, "status": "locked", "error": reason }),
        },
        // Config side-effect: drop the retained key without locking.
        "wipe_quick_unlock" => {
            state.vault_mgr.wipe_quick_unlock();
            json!({ "ok": true })
        }
        // Refresh the daemon's cached quick_unlock setting; sent by
        // `config set --quick-unlock` after the config file is persisted so
        // the hot paths never re-read config.json (see
        // DaemonState::quick_unlock_setting).
        "set_quick_unlock" => {
            let enabled = req
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            state.set_quick_unlock_enabled(enabled);
            // The daemon owns every other wipe trigger (strikes, suspend,
            // session ceiling, logout); disabling the setting is one more, so
            // it happens here rather than depending on the caller to send a
            // separate wipe request.
            if !enabled {
                state.vault_mgr.wipe_quick_unlock();
            }
            json!({ "ok": true, "quick_unlock_enabled": enabled })
        }
        "lock" => {
            let (outputs_cleared, lock_epoch) = state.lock_with_epoch();
            json!({
                "ok": true,
                "status": "locked",
                "outputs_cleared": outputs_cleared,
                "epoch_advanced": lock_epoch.is_some(),
                "lock_epoch": lock_epoch
            })
        }
        "sync" => match state.sync_with_client(client_context.as_ref()) {
            Ok(count) => json!({ "ok": true, "ciphers_count": count }),
            Err(e) => json!({ "ok": false, "error": e }),
        },
        "list" => {
            let trash = req.get("trash").and_then(Value::as_bool).unwrap_or(false);
            json!(state.vault_mgr.get_items_by_state(trash))
        }
        "search" => {
            let query = req.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let category = req.get("category").and_then(|v| v.as_str());
            let trash = req.get("trash").and_then(Value::as_bool).unwrap_or(false);
            json!(state
                .vault_mgr
                .search_items_by_state(query, category, trash))
        }
        // A legacy CLI may repeat the POST locally on any non-success reply.
        // Never dispatch a remote write for the legacy request.
        "ssh_key_create" => {
            json!({"ok":false, "outcome":"rejected", "error":"Update the CLI to create SSH keys safely."})
        }
        "ssh_key_create_v2" => match state.vault_mgr.write_ssh_key(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_create" => match state.vault_mgr.create_cipher(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_update" => match state.vault_mgr.update_cipher(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_delete" => match state.vault_mgr.delete_cipher(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_delete_trash" => match state
            .vault_mgr
            .delete_cipher_trash(req, client_context.as_ref())
        {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_restore" => match state.vault_mgr.restore_cipher(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_share" => match state.vault_mgr.share_cipher(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_collections" => match state
            .vault_mgr
            .update_cipher_collections(req, client_context.as_ref())
        {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "folder_list" => match state.vault_mgr.list_folders() {
            Ok(folders) => json!({ "ok": true, "folders": folders }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "org_list" => match state.vault_mgr.list_organizations() {
            Ok((organizations, collections)) => json!({
                "ok": true,
                "organizations": organizations,
                "collections": collections,
            }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "folder_resolve" => {
            let inner = req.get("mutation").unwrap_or(&req);
            let target = inner.get("target").and_then(Value::as_str).unwrap_or("");
            match state.vault_mgr.resolve_folder_target(target) {
                Ok(folder) => json!({
                    "ok": true,
                    "folder": {
                        "id": folder.id,
                        "name": folder.name,
                        "count": folder.count,
                    }
                }),
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "folder_create" => match state.vault_mgr.create_folder(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "folder_update" => match state.vault_mgr.update_folder(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "folder_delete" => match state.vault_mgr.delete_folder(req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "cipher_resolve" => {
            let target = req.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let trash = req.get("trash").and_then(Value::as_bool).unwrap_or(false);
            let purpose = req.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
            let resolution = if trash {
                state
                    .vault_mgr
                    .resolve_cipher_target_candidates_by_state(target, true)
            } else {
                state
                    .vault_mgr
                    .resolve_cipher_target_candidates_for_active_mutation(target, purpose)
            };
            match resolution {
                Ok(crate::vault::CipherTargetResolution::Exact(item)) => json!({
                    "ok": true,
                    "item": {
                        "id": item.id,
                        "name": item.name,
                        "type": item.type_name,
                        "organization_id": item.organization_id,
                        "edit": item.edit,
                        "view_password": item.view_password,
                        "can_delete": item.can_delete,
                        "can_restore": item.can_restore,
                    }
                }),
                Ok(crate::vault::CipherTargetResolution::Ambiguous(candidates)) => {
                    let candidate_items: Vec<Value> = candidates
                        .into_iter()
                        .map(|item| {
                            json!({
                                "id": item.id,
                                "name": item.name,
                                "type": item.type_name,
                                "sub_title": item.sub_title,
                                "organization_id": item.organization_id,
                                "edit": item.edit,
                                "view_password": item.view_password,
                                "can_delete": item.can_delete,
                                "can_restore": item.can_restore,
                            })
                        })
                        .collect();
                    let ids: Vec<&str> = candidate_items
                        .iter()
                        .filter_map(|c| c["id"].as_str())
                        .collect();
                    json!({
                        "ok": false,
                        "ambiguous": true,
                        "candidates": candidate_items,
                        "error": format!(
                            "Multiple ciphers matched '{}': [{}]. Specify by ID or narrower name.",
                            target,
                            ids.join(", ")
                        ),
                    })
                }
                Ok(crate::vault::CipherTargetResolution::NotFound(err)) => {
                    json!({ "ok": false, "error": err })
                }
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "get_item" => {
            let query = req.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let category = req.get("category").and_then(|v| v.as_str());
            if let Some(item) = state.vault_mgr.find_item(query, category) {
                json!({ "ok": true, "item": item, "lock_generation": session.map(|s| s.generation) })
            } else {
                json!({ "ok": false, "error": format!("Item '{}' not found in vault", query) })
            }
        }
        "vault_get" => {
            let target = req.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let trash = req.get("trash").and_then(Value::as_bool).unwrap_or(false);
            let cipher_type = req.get("type").and_then(|v| v.as_str());
            match state
                .vault_mgr
                .resolve_cipher_target_for_get(target, trash, cipher_type)
            {
                Ok(crate::vault::CipherTargetResolution::Exact(item)) => json!({
                    "ok": true,
                    "item": item,
                }),
                Ok(crate::vault::CipherTargetResolution::Ambiguous(candidates)) => {
                    let candidate_items: Vec<Value> = candidates
                        .into_iter()
                        .map(|item| {
                            json!({
                                "id": item.id,
                                "name": item.name,
                                "type": item.type_name,
                                "sub_title": item.sub_title,
                            })
                        })
                        .collect();
                    let ids: Vec<&str> = candidate_items
                        .iter()
                        .filter_map(|c| c["id"].as_str())
                        .collect();
                    json!({
                        "ok": false,
                        "ambiguous": true,
                        "candidates": candidate_items,
                        "error": format!(
                            "Multiple ciphers matched '{}': [{}]. Specify by ID, narrower name, or --type.",
                            target,
                            ids.join(", ")
                        ),
                    })
                }
                Ok(crate::vault::CipherTargetResolution::NotFound(err)) => {
                    json!({ "ok": false, "error": err })
                }
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "send_list" => match state.vault_mgr.get_send_summaries() {
            Ok(sends) => json!({
                "ok": true,
                "sends": sends,
            }),
            Err(err) => json!({ "ok": false, "error": err }),
        },
        "send_get" => {
            let target = req.get("target").and_then(Value::as_str).unwrap_or("");
            match state.vault_mgr.resolve_send(target) {
                Ok(crate::send::SendTargetResolution::Exact(send)) => json!({
                    "ok": true,
                    "send": send,
                    "lock_generation": session.map(|s| s.generation),
                }),
                Ok(crate::send::SendTargetResolution::Ambiguous(candidates)) => {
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
                Ok(crate::send::SendTargetResolution::NotFound(err)) => {
                    json!({ "ok": false, "error": err })
                }
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "send_create" => {
            let res = if req.get("file_path").is_some_and(|v| !v.is_null()) {
                state
                    .vault_mgr
                    .create_file_send(&req, client_context.as_ref())
            } else {
                state
                    .vault_mgr
                    .create_text_send(&req, client_context.as_ref())
            };
            match res {
                Ok(receipt) => receipt,
                Err(error) => error.response(),
            }
        }
        "send_edit" => match state.vault_mgr.edit_send(&req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "send_remove_password" => match state
            .vault_mgr
            .remove_send_password(&req, client_context.as_ref())
        {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "send_delete" => match state.vault_mgr.delete_send(&req, client_context.as_ref()) {
            Ok(receipt) => receipt,
            Err(error) => error.response(),
        },
        "vault_export" => {
            let format_raw = req
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("encrypted_json");
            let export_password = req
                .get("export_password")
                .and_then(Value::as_str)
                .map(|s| zeroize::Zeroizing::new(s.to_string()));
            match crate::vault_export::VaultExportFormat::parse(format_raw) {
                Ok(format) => match state
                    .vault_mgr
                    .export_personal_vault(format, export_password.as_deref().map(String::as_str))
                {
                    Ok(exported) => json!({
                        "ok": true,
                        "format": exported.format.as_str(),
                        "content": exported.content.as_str(),
                        "item_count": exported.item_count,
                        "folder_count": exported.folder_count,
                        "skipped": exported.skipped,
                        "warnings": exported.warnings,
                    }),
                    Err(err) => json!({ "ok": false, "error": err }),
                },
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "vault_import" => {
            let format_raw = req.get("format").and_then(Value::as_str).unwrap_or("auto");
            let file_path = req
                .get("file_path")
                .and_then(Value::as_str)
                .map(std::path::PathBuf::from);
            let content = req.get("content").and_then(Value::as_str);
            let folder_override = req.get("folder").and_then(Value::as_str);
            let import_password = req
                .get("import_password")
                .and_then(Value::as_str)
                .map(|s| zeroize::Zeroizing::new(s.to_string()));
            let dry_run = req.get("dry_run").and_then(Value::as_bool).unwrap_or(false);

            match crate::vault_import::VaultImportFormat::parse(format_raw) {
                Ok(format) => match state.vault_mgr.import_personal_vault(
                    file_path.as_deref(),
                    content,
                    format,
                    folder_override,
                    import_password.as_deref().map(String::as_str),
                    dry_run,
                    client_context.as_ref(),
                ) {
                    Ok(summary) => json!({
                        "ok": true,
                        "dry_run": summary.dry_run,
                        "detected_format": summary.detected_format,
                        "cipher_count": summary.cipher_count,
                        "folders_reused": summary.folders_reused,
                        "folders_created": summary.folders_created,
                        "skipped_unsupported": summary.skipped_unsupported,
                        "warnings": summary.warnings,
                    }),
                    Err(err) => json!({ "ok": false, "error": err }),
                },
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "get_ssh_key" => {
            let query = req.get("query").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(item) = state.vault_mgr.find_ssh_key(query) {
                json!({ "ok": true, "item": item })
            } else {
                json!({ "ok": false, "error": format!("SSH key item '{}' not found", query) })
            }
        }
        "attachment_download" => {
            let download_req = crate::attachment::AttachmentDownloadRequest {
                item_id: req.get("item_id").and_then(Value::as_str).unwrap_or(""),
                attachment_id: req
                    .get("attachment_id")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                filename: req.get("filename").and_then(Value::as_str).unwrap_or(""),
                output_dir: req.get("output_dir").and_then(Value::as_str),
                preview: req.get("preview").and_then(Value::as_bool).unwrap_or(false),
                expected_lock_generation: parse_expected_lock_generation(&req),
            };
            let res = crate::attachment::download_attachment_in_daemon(
                &state.vault_mgr,
                &download_req,
                None,
            );
            serde_json::to_value(res).unwrap_or_else(|e| {
                json!({
                    "ok": false,
                    "error": format!("Failed to serialize attachment response: {e}")
                })
            })
        }
        "attachment_upload" => {
            let item_id = req.get("item_id").and_then(Value::as_str).unwrap_or("");
            let file_path = req.get("file_path").and_then(Value::as_str).unwrap_or("");
            let file_name = req.get("file_name").and_then(Value::as_str);
            match state.vault_mgr.upload_attachment(
                item_id,
                file_path,
                file_name,
                client_context.as_ref(),
            ) {
                Ok(resp) => resp,
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "attachment_delete" => {
            let item_id = req.get("item_id").and_then(Value::as_str).unwrap_or("");
            let attachment_id = req
                .get("attachment_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            match state
                .vault_mgr
                .delete_attachment(item_id, attachment_id, client_context.as_ref())
            {
                Ok(resp) => resp,
                Err(err) => json!({ "ok": false, "error": err }),
            }
        }
        "totp" => {
            let secret = req.get("secret").and_then(|v| v.as_str());
            let query = req
                .get("query")
                .or_else(|| req.get("id"))
                .and_then(|v| v.as_str());

            if let Some(q) = query {
                match state.vault_mgr.find_item(q, None) {
                    Some(item) if crate::vault::passwords_hidden(&item) => json!({
                        "ok": false,
                        "error": crate::vault::hidden_password_error(&item)
                    }),
                    Some(item) => {
                        let totp_seed = item
                            .login
                            .as_ref()
                            .and_then(|l| l.get("totp"))
                            .and_then(|v| v.as_str());
                        if let Some(seed) = totp_seed {
                            if let Some(res) = crate::totp::generate_totp(seed, None, 6, 30) {
                                json!({
                                    "ok": true,
                                    "code": res.code,
                                    "ttl": res.ttl,
                                    "period": res.period,
                                    "lock_generation": session.map(|s| s.generation),
                                    "id": item.id,
                                    "name": item.name
                                })
                            } else {
                                json!({ "ok": false, "error": "Item has invalid TOTP configuration" })
                            }
                        } else {
                            json!({ "ok": false, "error": format!("Item '{}' has no TOTP configured", item.name) })
                        }
                    }
                    None => {
                        json!({ "ok": false, "error": format!("Item '{}' not found in vault", q) })
                    }
                }
            } else if let Some(sec) = secret {
                if let Some(res) = crate::totp::generate_totp(sec, None, 6, 30) {
                    json!({ "ok": true, "code": res.code, "ttl": res.ttl, "period": res.period })
                } else {
                    json!({ "ok": false, "error": "Invalid TOTP secret" })
                }
            } else {
                json!({ "ok": false, "error": "Missing TOTP secret or item query" })
            }
        }
        "copy" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let sensitive = req
                .get("sensitive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let timeout = req.get("timeout").and_then(|v| v.as_i64()).unwrap_or(30);
            let clip_mgr = crate::clipboard::ClipboardManager::default();
            if clip_mgr.copy(text, sensitive, timeout) {
                json!({ "ok": true })
            } else {
                json!({ "ok": false, "error": "Failed to copy to clipboard" })
            }
        }
        "generate_password" => {
            let is_passphrase = req
                .get("passphrase")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_passphrase {
                let options = crate::generator::PassphraseOptions {
                    words: req
                        .get("words")
                        .and_then(|v| v.as_u64())
                        .map(|w| w as usize)
                        .unwrap_or(crate::generator::DEFAULT_PASSPHRASE_WORDS),
                    separator: req
                        .get("separator")
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    capitalize: req
                        .get("capitalize")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                };
                match crate::generator::generate_passphrase(&options) {
                    Ok(secret) => json!({
                        "ok": true,
                        "password": secret.value,
                        "entropy": secret.entropy,
                        "type": secret.secret_type,
                    }),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            } else {
                let options = crate::generator::PasswordOptions {
                    length: req
                        .get("length")
                        .and_then(|v| v.as_u64())
                        .map(|l| l as usize)
                        .unwrap_or(crate::generator::DEFAULT_PASSWORD_LENGTH),
                    uppercase: req
                        .get("uppercase")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    lowercase: req
                        .get("lowercase")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    numbers: req.get("numbers").and_then(|v| v.as_bool()).unwrap_or(true),
                    special: req.get("special").and_then(|v| v.as_bool()).unwrap_or(true),
                    avoid_ambiguous: req
                        .get("avoid_ambiguous")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    min_numbers: req
                        .get("min_numbers")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize)
                        .unwrap_or(1),
                    min_special: req
                        .get("min_special")
                        .and_then(|v| v.as_u64())
                        .map(|s| s as usize)
                        .unwrap_or(1),
                };
                match crate::generator::generate_password(&options) {
                    Ok(secret) => json!({
                        "ok": true,
                        "password": secret.value,
                        "entropy": secret.entropy,
                        "type": secret.secret_type,
                    }),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            }
        }
        "set_auto_lock" => {
            if let Some(secs) = req.get("auto_lock_seconds").and_then(|v| v.as_u64()) {
                state.set_auto_lock_duration(Duration::from_secs(secs));
                json!({ "ok": true, "auto_lock_seconds": secs })
            } else {
                let mins = req
                    .get("auto_lock")
                    .or_else(|| req.get("auto_lock_minutes"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15);
                state.set_auto_lock_minutes(mins);
                json!({ "ok": true, "auto_lock_minutes": mins })
            }
        }
        "server_capabilities" => {
            let refresh = req.get("refresh").and_then(Value::as_bool).unwrap_or(false);
            let cfg = crate::config::ConfigManager::default().load();
            let caps = crate::capabilities::get_or_discover_capabilities(
                &cfg.server_url,
                refresh,
                client_context.as_ref(),
                Some(&cfg),
            );

            match caps {
                Ok(c) => json!({
                    "ok": true,
                    "server_url": c.server_url,
                    "server_version": c.server_version,
                    "server_name": c.server_name,
                    "server_vendor_version": c.server_vendor_version,
                    "git_hash": c.git_hash,
                    "cached_at": c.cached_at,
                    "feature_states": c.feature_states,
                    "matrix": c.matrix,
                }),
                Err(err) => json!({
                    "ok": false,
                    "error": err,
                }),
            }
        }
        other => json!({ "ok": false, "error": format!("Unknown action: {}", other) }),
    };

    if let Value::Object(ref mut map) = response {
        map.entry("protocol_version".to_string())
            .or_insert_with(|| json!(CURRENT_PROTOCOL_VERSION));
    }

    let session_changed = reads_plaintext
        && state.vault_mgr.cache_session().ok().is_none_or(|now| {
            !now.unlocked || session.is_none_or(|then| now.generation != then.generation)
        });
    write_plaintext_response(&mut stream, &response, session_changed);

    // `vault_export` copies the serialized export into the response envelope. The
    // engine's original buffer is `Zeroizing`, so wipe this copy too instead of
    // leaving plaintext export bytes in freed memory.
    if let Some(Value::String(content)) = response.get_mut("content") {
        use zeroize::Zeroize;
        content.zeroize();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_bounded_line_accepts_within_and_at_limit() {
        let mut reader = BufReader::new(Cursor::new(b"{\"action\":\"ping\"}\n"));
        match read_bounded_line(&mut reader, 64).unwrap() {
            BoundedLine::Ok(line) => assert_eq!(line.as_str(), "{\"action\":\"ping\"}\n"),
            BoundedLine::TooLarge => panic!("expected Ok"),
        }

        let exact = "a".repeat(16);
        let mut exact_reader = BufReader::new(Cursor::new(exact.as_bytes()));
        match read_bounded_line(&mut exact_reader, 16).unwrap() {
            BoundedLine::Ok(line) => assert_eq!(line.as_str(), exact),
            BoundedLine::TooLarge => panic!("expected Ok at exact limit"),
        }
    }

    #[test]
    fn read_bounded_line_rejects_oversized_and_utf8_split() {
        let oversized = format!("{}\n", "x".repeat(32));
        let mut reader = BufReader::new(Cursor::new(oversized.as_bytes()));
        assert!(matches!(
            read_bounded_line(&mut reader, 16).unwrap(),
            BoundedLine::TooLarge
        ));

        // Multi-byte UTF-8 split across the cap boundary must still report TooLarge
        // rather than InvalidData.
        let multibyte = "é".repeat(20);
        let mut mb_reader = BufReader::new(Cursor::new(multibyte.as_bytes()));
        assert!(matches!(
            read_bounded_line(&mut mb_reader, 15).unwrap(),
            BoundedLine::TooLarge
        ));
    }

    #[test]
    fn read_bounded_line_preserves_remaining_stream_for_followup_reads() {
        let payload = b"first-line\nsecond-line\n";
        let mut reader = BufReader::new(Cursor::new(payload));
        match read_bounded_line(&mut reader, 64).unwrap() {
            BoundedLine::Ok(line) => assert_eq!(line.as_str(), "first-line\n"),
            BoundedLine::TooLarge => panic!("expected Ok"),
        }
        let mut followup = String::new();
        reader.read_line(&mut followup).unwrap();
        assert_eq!(followup, "second-line\n");
    }
}
