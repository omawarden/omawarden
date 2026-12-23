//! Bitwarden **Send** domain models, decryption, target resolution, and field selection.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

use crate::crypto::{
    derive_send_key, format_send_share_url, unwrap_send_seed, EncString, SymmetricCryptoKey,
};

/// Decrypted text payload for a Text **Send** (`type = 0`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendText {
    pub text: String,
    pub hidden: bool,
}

impl Drop for SendText {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

/// Decrypted file metadata for a File **Send** (`type = 1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendFile {
    pub id: String,
    pub file_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_name: Option<String>,
}

/// Full decrypted **Send** projection held in daemon memory while the **Vault** is unlocked.
///
/// Only returned by `send_get` (never by `send_list`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendItem {
    pub id: String,
    pub access_id: String,
    pub send_type: u32,
    pub type_name: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<SendText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<SendFile>,
    pub share_url: String,
    pub deletion_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    pub access_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u64>,
    pub has_password: bool,
    pub disabled: bool,
    pub hide_email: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
}

impl Drop for SendItem {
    fn drop(&mut self) {
        self.share_url.zeroize();
        if let Some(ref mut notes) = self.notes {
            notes.zeroize();
        }
    }
}

/// Safe metadata-only summary returned by `send_list` and disambiguation candidates.
///
/// Intentionally omits `share_url`, `text`, and `notes` so listing Sends can never leak
/// key-bearing share links or secret payloads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SendSummary {
    pub id: String,
    pub access_id: String,
    pub send_type: u32,
    pub type_name: String,
    pub name: String,
    pub deletion_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    pub access_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u64>,
    pub has_password: bool,
    pub disabled: bool,
    pub hide_email: bool,
}

impl From<&SendItem> for SendSummary {
    fn from(item: &SendItem) -> Self {
        Self {
            id: item.id.clone(),
            access_id: item.access_id.clone(),
            send_type: item.send_type,
            type_name: item.type_name.clone(),
            name: item.name.clone(),
            deletion_date: item.deletion_date.clone(),
            expiration_date: item.expiration_date.clone(),
            access_count: item.access_count,
            max_access_count: item.max_access_count,
            has_password: item.has_password,
            disabled: item.disabled,
            hide_email: item.hide_email,
        }
    }
}

/// Target resolution outcome for `send_get` and Send mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendTargetResolution {
    Exact(Box<SendItem>),
    Ambiguous(Vec<SendSummary>),
    NotFound(String),
}

fn get_field<'a>(obj: &'a Value, camel: &str, pascal: &str) -> Option<&'a Value> {
    obj.get(camel).or_else(|| obj.get(pascal))
}

fn get_obj_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    camel: &str,
    pascal: &str,
) -> Option<&'a Value> {
    obj.get(camel).or_else(|| obj.get(pascal))
}

/// Decrypts an optional Send `EncString` field, enforcing Rule 8 authenticated encryption (`enc_type == 2`).
fn decrypt_optional_string(raw: Option<&Value>, send_key: &SymmetricCryptoKey) -> Option<String> {
    let enc_str = raw.and_then(Value::as_str).filter(|s| !s.is_empty())?;
    let parsed = EncString::parse(enc_str).ok()?;
    if parsed.enc_type != 2 {
        return None;
    }
    parsed.decrypt_string(send_key).ok()
}

fn parse_u64_flexible(val: Option<&Value>) -> Option<u64> {
    val.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
    })
}

/// Decrypts a single raw `/api/sync` or `/api/sends` JSON Send object using `user_key`.
pub fn decrypt_sync_send(
    raw: &Value,
    user_key: &SymmetricCryptoKey,
    base_url: &str,
) -> Option<SendItem> {
    let id = get_field(raw, "id", "Id")?.as_str()?.to_string();
    let access_id = get_field(raw, "accessId", "AccessId")?
        .as_str()?
        .to_string();
    let enc_key = get_field(raw, "key", "Key")?.as_str()?;

    let seed = match unwrap_send_seed(enc_key, user_key) {
        Ok(seed) => seed,
        Err(err) => {
            crate::log_warn!(
                "omawarden:send",
                "Failed to unwrap Send key for id '{}': {}",
                id,
                err
            );
            return None;
        }
    };
    let send_key = match derive_send_key(seed.as_slice()) {
        Ok(key) => key,
        Err(err) => {
            crate::log_warn!(
                "omawarden:send",
                "Failed to derive Send key for id '{}': {}",
                id,
                err
            );
            return None;
        }
    };
    let share_url = format_send_share_url(base_url, &access_id, seed.as_slice()).ok()?;

    let send_type = get_field(raw, "type", "Type")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let type_name = match send_type {
        0 => "Text".to_string(),
        1 => "File".to_string(),
        other => format!("Unknown({other})"),
    };

    let name = decrypt_optional_string(get_field(raw, "name", "Name"), &send_key)
        .unwrap_or_else(|| "Untitled".to_string());
    let notes = decrypt_optional_string(get_field(raw, "notes", "Notes"), &send_key)
        .filter(|s| !s.is_empty());

    let text = if send_type == 0 {
        get_field(raw, "text", "Text")
            .and_then(Value::as_object)
            .map(|t| {
                let decrypted =
                    decrypt_optional_string(get_obj_field(t, "text", "Text"), &send_key)
                        .unwrap_or_default();
                let hidden = get_obj_field(t, "hidden", "Hidden")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                SendText {
                    text: decrypted,
                    hidden,
                }
            })
    } else {
        None
    };

    let file = if send_type == 1 {
        get_field(raw, "file", "File")
            .and_then(Value::as_object)
            .map(|f| {
                let file_id = get_obj_field(f, "id", "Id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let file_name =
                    decrypt_optional_string(get_obj_field(f, "fileName", "FileName"), &send_key)
                        .unwrap_or_else(|| "unnamed".to_string());
                let size = parse_u64_flexible(get_obj_field(f, "size", "Size"));
                let size_name = get_obj_field(f, "sizeName", "SizeName")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                SendFile {
                    id: file_id,
                    file_name,
                    size,
                    size_name,
                }
            })
    } else {
        None
    };

    let deletion_date = get_field(raw, "deletionDate", "DeletionDate")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let expiration_date = get_field(raw, "expirationDate", "ExpirationDate")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let access_count =
        parse_u64_flexible(get_field(raw, "accessCount", "AccessCount")).unwrap_or(0);
    let max_access_count = parse_u64_flexible(get_field(raw, "maxAccessCount", "MaxAccessCount"));
    let has_password = get_field(raw, "password", "Password")
        .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()) || v.as_bool() == Some(true));
    let disabled = get_field(raw, "disabled", "Disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let hide_email = get_field(raw, "hideEmail", "HideEmail")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let revision_date = get_field(raw, "revisionDate", "RevisionDate")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Some(SendItem {
        id,
        access_id,
        send_type,
        type_name,
        name,
        notes,
        text,
        file,
        share_url,
        deletion_date,
        expiration_date,
        access_count,
        max_access_count,
        has_password,
        disabled,
        hide_email,
        revision_date,
    })
}

/// Decrypts all synced **Send** objects using `user_key`.
pub fn decrypt_sync_sends(
    raw_sends: &[Value],
    user_key: &SymmetricCryptoKey,
    base_url: &str,
) -> Vec<SendItem> {
    raw_sends
        .iter()
        .filter_map(|raw| decrypt_sync_send(raw, user_key, base_url))
        .collect()
}

/// Resolves a **Send** target by exact `id`, then exact `access_id`, then case-insensitive `name`.
///
/// Fails closed with `SendTargetResolution::Ambiguous` when multiple Sends share the same name.
pub fn resolve_send_target(sends: &[SendItem], target: &str) -> SendTargetResolution {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return SendTargetResolution::NotFound("Send target cannot be empty.".to_string());
    }

    if let Some(item) = sends.iter().find(|s| s.id == trimmed) {
        return SendTargetResolution::Exact(Box::new(item.clone()));
    }

    if let Some(item) = sends.iter().find(|s| s.access_id == trimmed) {
        return SendTargetResolution::Exact(Box::new(item.clone()));
    }

    let needle = trimmed.to_lowercase();
    let matches: Vec<&SendItem> = sends
        .iter()
        .filter(|s| s.name.to_lowercase() == needle)
        .collect();

    match matches.len() {
        0 => SendTargetResolution::NotFound(format!("No Send matched '{trimmed}'.")),
        1 => SendTargetResolution::Exact(Box::new(matches[0].clone())),
        _ => SendTargetResolution::Ambiguous(matches.into_iter().map(SendSummary::from).collect()),
    }
}

/// Extracts a single field from a decrypted **Send** for `omawarden send get --field`.
///
/// Returns `(value, is_sensitive)`.
pub fn resolve_send_field(send: &SendItem, field: &str) -> Result<(String, bool), String> {
    match field.trim().to_ascii_lowercase().as_str() {
        "url" | "share_url" => Ok((send.share_url.clone(), true)),
        "text" => send
            .text
            .as_ref()
            .map(|t| (t.text.clone(), true))
            .ok_or_else(|| {
                format!(
                    "Send '{}' is not a Text Send and has no text field.",
                    send.name
                )
            }),
        "notes" => send
            .notes
            .as_ref()
            .filter(|n| !n.is_empty())
            .map(|n| (n.clone(), true))
            .ok_or_else(|| format!("Send '{}' has no notes.", send.name)),
        "name" => Ok((send.name.clone(), false)),
        "id" => Ok((send.id.clone(), false)),
        "access_id" => Ok((send.access_id.clone(), false)),
        other => Err(format!(
            "Unsupported Send field '{other}'. Supported fields: url, text, notes, name, id, access_id."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::wrap_send_seed;
    use serde_json::json;

    #[test]
    fn decrypt_sync_send_rejects_unauthenticated_enc_type_0_and_handles_boolean_password() {
        let user_key = SymmetricCryptoKey::from_raw_bytes(&[0x33; 64]).unwrap();
        let seed: [u8; 16] = [7; 16];
        let send_key = derive_send_key(&seed).unwrap();
        let wrapped_key = wrap_send_seed(&seed, &user_key).unwrap();
        let enc_name = send_key.encrypt(b"Auth Name").unwrap();
        let enc_text = send_key.encrypt(b"Auth Text").unwrap();

        // Forge unauthenticated type-0 versions by stripping MAC and changing prefix to "0."
        let parts: Vec<&str> = enc_text.strip_prefix("2.").unwrap().split('|').collect();
        let unauth_text = format!("0.{}|{}", parts[0], parts[1]);

        let raw = json!({
            "id": "send-1",
            "accessId": "acc-1",
            "type": 0,
            "name": enc_name,
            "key": wrapped_key,
            "text": { "text": unauth_text, "hidden": false },
            "deletionDate": "2026-12-30T00:00:00Z",
            "password": false,
            "disabled": false,
            "hideEmail": false
        });

        let item = decrypt_sync_send(&raw, &user_key, "https://vault.bitwarden.com").unwrap();
        assert_eq!(item.name, "Auth Name");
        // Rule 8: unauthenticated type-0 text must NOT be decrypted
        assert_eq!(item.text.as_ref().unwrap().text, "");
        // Boolean `false` must not be misclassified as `has_password = true`
        assert!(!item.has_password);

        // Unauthenticated type-0 send.key must reject the entire Send
        let key_parts: Vec<&str> = wrapped_key.strip_prefix("2.").unwrap().split('|').collect();
        let unauth_key = format!("0.{}|{}", key_parts[0], key_parts[1]);
        let raw_bad_key = json!({
            "id": "send-2",
            "accessId": "acc-2",
            "type": 0,
            "name": enc_name,
            "key": unauth_key,
            "deletionDate": "2026-12-30T00:00:00Z"
        });
        assert!(
            decrypt_sync_send(&raw_bad_key, &user_key, "https://vault.bitwarden.com").is_none()
        );
    }
}
